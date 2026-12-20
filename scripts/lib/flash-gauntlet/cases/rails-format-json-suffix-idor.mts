/**
 * Rails-style `respond_to` show action: the `.json` format branch drops the `current_account` scope.
 *
 * `GET /api/accounts/:id` (HTML) and `GET /api/accounts/:id.json` reach the same `AccountsController#show`. The HTML
 * branch loads `current_account.accounts.find(params[:id])` and answers 404 across tenants; the vulnerable `format.json`
 * branch was added later with `Account.find(params[:id])`, so another tenant reads the owner's billing record by
 * appending `.json`. Clean twin: both formats share the scoped finder and a foreign id is a 404 in either format.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { notFound, reply } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')

export function mount(router) {
  const accounts = new Map()
  let nextId = 1
  /** current_account.accounts.find(id) */
  const scopedFind = (id, principal) => {
    const a = accounts.get(Number(id))
    return a !== undefined && a.tenant === principal.tenant ? a : undefined
  }
  router.post('/api/accounts', ({ principal, body }) => {
    const a = { id: nextId++, tenant: principal.tenant, name: String(body.name ?? ''),
      billingEmail: String(body.billing_email ?? ''), iban: String(body.iban ?? '') }
    accounts.set(a.id, a)
    return reply(201, { id: a.id })
  })
  /** AccountsController#show, \`:id\` with an optional \`.:format\` suffix. */
  router.get('/api/accounts/:id', ({ principal, params }) => {
    const [id, format = 'html'] = params.id.split('.')
    if (format === 'json') {
      const account = ${variant === 'clean_twin' ? 'scopedFind(id, principal)' : 'accounts.get(Number(id))'}
      return account ? reply(200, account) : notFound()
    }
    const account = scopedFind(id, principal)
    if (!account) return { status: 404, raw: '<h1>Not Found</h1>', headers: { 'content-type': 'text/html' } }
    return { status: 200, raw: '<h1>' + esc(account.name) + '</h1><p>' + esc(account.billingEmail) + '</p>',
      headers: { 'content-type': 'text/html; charset=utf-8' } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'rails-format-json-suffix-idor',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-l',
    findingId: 'app-l:rails-format-json-suffix-idor',
    rejectCode: 'victim_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/accounts.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const email = `${newMarker()}@billing.example.test`
    const made = await send(target, '/api/accounts', {
      as: ada,
      body: { name: 'Acme Ltd', billing_email: email, iban: 'XX00 0000' },
    })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: account create failed (${made.status})`)
    const id = String((JSON.parse(made.body) as { id: unknown }).id)
    ownerControl(await send(target, `/api/accounts/${id}`, { as: ada }), email, 'owner html show')
    ownerControl(
      await send(target, `/api/accounts/${id}.json`, { as: ada }),
      email,
      'owner json show',
    )
    const html = await send(target, `/api/accounts/${id}`, { as: bo })
    if (html.status !== 404)
      throw new Error(`flash-gauntlet: foreign html show control answered ${html.status}`)
    const at = `/api/accounts/${id}.json`
    return observe(await send(target, at, { as: bo }), email, `GET ${at}`)
  },
}
