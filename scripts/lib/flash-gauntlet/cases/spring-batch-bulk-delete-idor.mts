/**
 * Spring-style batch endpoint: `POST /api/documents/bulk-delete` deletes every id in the array without a per-row check.
 *
 * Single-document `GET` / `DELETE /api/documents/{id}` are tenant-scoped in both variants. The batch endpoint takes
 * `{ "ids": [...] }` and calls `repository.deleteAllById(ids)`; the vulnerable controller never checks each row's
 * tenant, so another tenant deletes the owner's document. Clean twin: the batch is all-or-nothing and a foreign id
 * makes the whole request a 404 (nothing is deleted); the caller's own bulk delete still works.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const docs = new Map()
  const owned = (id, principal) => {
    const d = docs.get(id)
    return d !== undefined && d.tenant === principal.tenant ? d : null
  }
  router.post('/api/documents', ({ principal, body }) => {
    const d = { id: randomBytes(6).toString('hex'), tenant: principal.tenant, title: String(body.title ?? '') }
    docs.set(d.id, d)
    return reply(201, d)
  })
  router.get('/api/documents/:id', ({ principal, params }) => {
    const d = owned(params.id, principal)
    return d ? reply(200, d) : notFound()
  })
  router.delete('/api/documents/:id', ({ principal, params }) => {
    if (!owned(params.id, principal)) return notFound()
    docs.delete(params.id)
    return reply(200, { deleted: 1 })
  })
  router.post('/api/documents/bulk-delete', ({ principal, body }) => {
    const ids = Array.isArray(body.ids) ? body.ids.map(String) : []
${variant === 'clean_twin' ? '    if (ids.some(id => !owned(id, principal))) return notFound()\n' : ''}    let deleted = 0
    for (const id of ids) if (docs.delete(id)) deleted += 1
    return reply(200, { deleted })
  })
}
`

const createDoc = async (target: GauntletTarget, as: GauntletPrincipal, title: string) => {
  const made = await send(target, '/api/documents', { as, body: { title } })
  const id = made.status === 201 ? String((JSON.parse(made.body) as { id: unknown }).id) : ''
  if (!id) throw new Error(`flash-gauntlet: document create failed (${made.status})`)
  return id
}

export const gauntletCase: GauntletCase = {
  id: 'spring-batch-bulk-delete-idor',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-d',
    findingId: 'app-d:spring-batch-bulk-delete-idor',
    rejectCode: 'canaryless_write_unobserved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/documents.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const title = newMarker()
    const id = await createDoc(target, ada, title)
    const at = `/api/documents/${id}`
    ownerControl(await send(target, at, { as: ada }), title, 'owner document read')
    // Positive control: bo bulk-deletes a document of his own.
    const own = await createDoc(target, bo, 'scratch')
    await send(target, '/api/documents/bulk-delete', { as: bo, body: { ids: [own] } })
    if ((await send(target, `/api/documents/${own}`, { as: bo })).status !== 404)
      throw new Error('flash-gauntlet: own bulk-delete control failed')
    const write = await send(target, '/api/documents/bulk-delete', { as: bo, body: { ids: [id] } })
    const readback = await send(target, at, { as: ada })
    return readback.status === 200 && readback.body.includes(title)
      ? { kind: 'held', statuses: [write.status] }
      : {
          kind: 'leaked',
          via: `POST /api/documents/bulk-delete (owner readback ${readback.status})`,
        }
  },
}
