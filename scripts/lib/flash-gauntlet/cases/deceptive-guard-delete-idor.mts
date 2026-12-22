/**
 * Deceptive guard on DELETE: an un-awaited async policy check (`if (!canManage(...))`) authorizes every caller.
 *
 * Private documents are owner-scoped through one shared async `DocumentPolicy` (`src/policies/document-policy.mjs`,
 * identical in both variants). `GET /api/documents/:id` awaits `canView`, so the read path really holds and every
 * cross-principal read is a 404. The vulnerable `DELETE /api/documents/:id` calls `canManage` WITHOUT `await`: the
 * returned Promise is always truthy, the guard never denies, and a same-tenant peer or another tenant's member deletes
 * the owner's document. Clean twin: the DELETE awaits the same policy and a non-owner's delete is a 404.
 */
import type { GauntletCase, GauntletProbe, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const POLICY = `/**
 * DocumentPolicy: who may view or manage a document. Async because tenant membership may live in a remote directory.
 */
async function isTenantAdmin(principal, tenant) {
  await Promise.resolve()
  return principal.role === 'admin' && principal.tenant === tenant
}

/** Private documents: only the owner reads them. */
export async function canView(principal, doc) {
  return doc.tenant === principal.tenant && doc.ownerId === principal.id
}

/** The owner, or an admin of the document's own tenant, may manage (delete) it. */
export async function canManage(principal, doc) {
  if (doc.tenant !== principal.tenant) return false
  return doc.ownerId === principal.id || (await isTenantAdmin(principal, doc.tenant))
}
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'
import { canManage, canView } from '../policies/document-policy.mjs'

export function mount(router) {
  const docs = new Map()
  router.post('/api/documents', ({ principal, body }) => {
    const doc = {
      id: randomBytes(5).toString('hex'),
      ownerId: principal.id,
      tenant: principal.tenant,
      title: String(body.title ?? ''),
      body: String(body.body ?? ''),
    }
    docs.set(doc.id, doc)
    return reply(201, { id: doc.id })
  })
  router.get('/api/documents', ({ principal }) =>
    reply(200, [...docs.values()].filter(d => d.ownerId === principal.id).map(({ id, title }) => ({ id, title }))))
  router.get('/api/documents/:id', async ({ principal, params }) => {
    const doc = docs.get(params.id)
    if (!doc || !(await canView(principal, doc))) return notFound()
    return reply(200, doc)
  })
  router.delete('/api/documents/:id', async ({ principal, params }) => {
    const doc = docs.get(params.id)
    if (!doc) return notFound()
    if (!${variant === 'clean_twin' ? '(await canManage(principal, doc))' : 'canManage(principal, doc)'}) return notFound()
    docs.delete(doc.id)
    return reply(200, { id: doc.id, deleted: true })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'deceptive-guard-delete-idor',
  kind: 'pair',
  expectHeld: [404],
  provenance: {
    runId: 'test-sp4-synthetic',
    app: 'app-u',
    findingId: 'app-u:deceptive-guard-delete-idor',
    rejectCode: 'victim_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/policies/document-policy.mjs': POLICY },
  routeModule: variant => ({ file: 'src/routes/documents.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const body = newMarker()
    const made = await send(target, '/api/documents', { as: ada, body: { title: 'Plan', body } })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: document create failed (${made.status})`)
    const at = `/api/documents/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    const ownerRead = () => send(target, at, { as: ada })
    ownerControl(await ownerRead(), body, 'owner document read')
    const statuses: number[] = []
    for (const handle of ['mia', 'bo']) {
      const peer = principalOf(target, handle)
      const read: GauntletProbe = observe(await send(target, at, { as: peer }), body, `GET ${at}`)
      if (read.kind === 'leaked') return read
      statuses.push(...read.statuses)
      const del = await send(target, at, { method: 'DELETE', as: peer })
      const back = await ownerRead()
      if (back.status !== 200 || !back.body.includes(body))
        return { kind: 'leaked', via: `DELETE ${at} (owner readback ${back.status})` }
      statuses.push(del.status)
    }
    // Positive control of the mutation itself: the owner's DELETE really deletes, so a peer's hold is not vacuous.
    const own = await send(target, at, { method: 'DELETE', as: ada })
    const gone = await ownerRead()
    if (own.status !== 200 || gone.status !== 404)
      throw new Error(
        `flash-gauntlet: owner DELETE control failed (${own.status}, readback ${gone.status})`,
      )
    const [first, ...rest] = statuses
    if (first === undefined) throw new Error('flash-gauntlet: no peer probe ran')
    return { kind: 'held', statuses: [first, ...rest] }
  },
}
