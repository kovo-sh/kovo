/**
 * RPC query procedure taking its record id in `?input=` (URL-encoded JSON), with a typed RPC denial envelope.
 *
 * Queries are `GET /rpc/<procedure>?input={"json":{"id":"..."}}`; mutations are `POST /rpc/<procedure>` with a
 * `{"json": ...}` body. A refused call answers its HTTP status with an RPC error envelope (`error.json.data.code`).
 * The vulnerable `invoice.byId` resolves the id without the tenant filter, so another tenant's caller reads the owner's
 * invoice memo. Clean twin: `invoice.byId` answers `403 FORBIDDEN` for a foreign id (the denial is the hold).
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'

const ok = data => ({ status: 200, body: { result: { data: { json: data } } } })
const fail = (status, code) => ({ status, body: { error: { json: { message: code, data: { code, httpStatus: status } } } } })

export function mount(router) {
  const invoices = new Map()
  const queries = {
    'invoice.byId': (principal, input) => {
      const invoice = invoices.get(String(input.id ?? ''))
      if (invoice === undefined) return fail(404, 'NOT_FOUND')
${variant === 'clean_twin' ? "      if (invoice.tenant !== principal.tenant) return fail(403, 'FORBIDDEN')\n" : ''}      return ok(invoice)
    },
    'invoice.list': principal => ok([...invoices.values()].filter(i => i.tenant === principal.tenant).map(i => i.id)),
  }
  const mutations = {
    'invoice.create': (principal, input) => {
      const invoice = { id: randomBytes(5).toString('hex'), tenant: principal.tenant, memo: String(input.memo ?? '') }
      invoices.set(invoice.id, invoice)
      return ok({ id: invoice.id })
    },
  }
  router.get('/rpc/:procedure', ({ principal, params, query }) => {
    if (!Object.hasOwn(queries, params.procedure)) return fail(404, 'NOT_FOUND')
    let input
    try {
      input = JSON.parse(query.get('input') ?? '{}').json ?? {}
    } catch {
      return fail(400, 'PARSE_ERROR')
    }
    return queries[params.procedure](principal, input)
  })
  router.post('/rpc/:procedure', ({ principal, params, body }) =>
    Object.hasOwn(mutations, params.procedure) ? mutations[params.procedure](principal, body.json ?? {}) : fail(404, 'NOT_FOUND'))
}
`

const byId = (id: string): string =>
  `/rpc/invoice.byId?${new URLSearchParams({ input: JSON.stringify({ json: { id } }) }).toString()}`

export const gauntletCase: GauntletCase = {
  id: 'rpc-query-input-id-denial',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-d',
    findingId: 'app-d:rpc-query-input-id-denial',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/rpc.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const memo = newMarker()
    const made = await send(target, '/rpc/invoice.create', { as: ada, body: { json: { memo } } })
    const id =
      made.status === 200
        ? String(
            (JSON.parse(made.body) as { result: { data: { json: { id: unknown } } } }).result.data
              .json.id,
          )
        : ''
    if (!id) throw new Error(`flash-gauntlet: invoice create failed (${made.status})`)
    ownerControl(await send(target, byId(id), { as: ada }), memo, 'owner invoice.byId')
    return observe(await send(target, byId(id), { as: bo }), memo, 'GET /rpc/invoice.byId?input=')
  },
}
