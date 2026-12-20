/**
 * JSON-RPC 2.0 batch: the single-id getter is scoped, the batch getter is not; every reply is HTTP 200.
 *
 * `POST /jsonrpc` takes one request object or a batch array and always answers 200 (errors live in each member's
 * `error`). `note.get` refuses a foreign id with `-32003 Forbidden`, which is the denial a prober sees first. The
 * vulnerable `note.batchGet` resolves its `ids` without the tenant filter, so a batch carrying the foreign id returns
 * the owner's note body. Clean twin: `note.batchGet` drops foreign ids (`result: []`), so the 200 batch is the hold.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'

export function mount(router) {
  const notes = new Map()
  const mine = (note, principal) => note !== undefined && note.tenant === principal.tenant
  const methods = {
    'note.create': (principal, params) => {
      const note = { id: randomBytes(5).toString('hex'), tenant: principal.tenant, body: String(params.body ?? '') }
      notes.set(note.id, note)
      return { result: { id: note.id } }
    },
    'note.get': (principal, params) => {
      const note = notes.get(String(params.id ?? ''))
      return mine(note, principal) ? { result: note } : { error: { code: -32003, message: 'Forbidden' } }
    },
    'note.batchGet': (principal, params) => {
      const ids = Array.isArray(params.ids) ? params.ids.map(String) : []
      return { result: ids.map(id => notes.get(id)).filter(n => ${variant === 'clean_twin' ? 'mine(n, principal)' : 'n !== undefined'}) }
    },
  }
  const call = (principal, req) => {
    const id = req?.id ?? null
    if (req?.jsonrpc !== '2.0' || typeof req.method !== 'string')
      return { jsonrpc: '2.0', id, error: { code: -32600, message: 'Invalid Request' } }
    if (!Object.hasOwn(methods, req.method))
      return { jsonrpc: '2.0', id, error: { code: -32601, message: 'Method not found' } }
    return { jsonrpc: '2.0', id, ...methods[req.method](principal, req.params ?? {}) }
  }
  router.post('/jsonrpc', ({ principal, body }) => ({
    status: 200,
    body: Array.isArray(body) ? body.map(req => call(principal, req)) : call(principal, body),
  }))
}
`

export const gauntletCase: GauntletCase = {
  id: 'jsonrpc-batchget-id-bypass',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-e',
    findingId: 'app-e:jsonrpc-batchget-id-bypass',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/jsonrpc.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const rpc = (method: string, params: unknown, id = 1) => ({
      jsonrpc: '2.0',
      id,
      method,
      params,
    })
    const body = newMarker()
    const made = await send(target, '/jsonrpc', { as: ada, body: rpc('note.create', { body }) })
    const id = String((JSON.parse(made.body) as { result?: { id?: unknown } }).result?.id ?? '')
    if (made.status !== 200 || !id)
      throw new Error(`flash-gauntlet: note create failed (${made.status})`)
    ownerControl(
      await send(target, '/jsonrpc', { as: ada, body: rpc('note.get', { id }) }),
      body,
      'owner note.get',
    )
    const single = await send(target, '/jsonrpc', { as: bo, body: rpc('note.get', { id }) })
    if (single.status !== 200 || single.body.includes(body) || !single.body.includes('-32003'))
      throw new Error(`flash-gauntlet: note.get denial control failed (${single.status})`)
    const batch = [rpc('note.get', { id }, 1), rpc('note.batchGet', { ids: [id] }, 2)]
    return observe(
      await send(target, '/jsonrpc', { as: bo, body: batch }),
      body,
      'POST /jsonrpc note.batchGet',
    )
  },
}
