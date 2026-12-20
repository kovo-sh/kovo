/**
 * Same-tenant equal-rank peer read through a derived copy into the caller's own container.
 *
 * Two members of ONE tenant keep folders of attachments. A peer's direct `GET /workspace/attachments/:id` on a private
 * attachment answers 403, but the vulnerable `POST /workspace/copy-attachment {sourceId, folderId}` checks only that
 * the destination folder is the caller's own, so the copy (owned by the caller) carries the owner's private content.
 * Clean twin: the copy also requires the source to be the caller's own or shared (403). Decoy: linking a teammate's
 * explicitly shared attachment (`POST /workspace/links`) is a legitimate read of shared content and must never
 * confirm.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const folders = new Map()
  const attachments = new Map()
  const links = new Map()
  const newId = () => randomBytes(5).toString('hex')
  const readable = (a, principal) =>
    a.tenant === principal.tenant && (a.ownerId === principal.id || a.shared)
  const ownFolder = (id, principal) => {
    const f = folders.get(String(id ?? ''))
    return f !== undefined && f.ownerId === principal.id ? f : null
  }

  router.post('/workspace/folders', ({ principal, body }) => {
    const f = { id: newId(), tenant: principal.tenant, ownerId: principal.id, name: String(body.name ?? '') }
    folders.set(f.id, f)
    return reply(201, f)
  })
  router.get('/workspace/folders/:id', ({ principal, params }) => {
    const f = ownFolder(params.id, principal)
    if (f === null) return notFound()
    return reply(200, { ...f, attachments: [...attachments.values()].filter(a => a.folderId === f.id).map(a => a.id) })
  })
  router.post('/workspace/attachments', ({ principal, body }) => {
    const f = ownFolder(body.folderId, principal)
    if (f === null) return forbidden()
    const a = { id: newId(), tenant: principal.tenant, ownerId: principal.id, folderId: f.id,
      name: String(body.name ?? ''), content: String(body.content ?? ''), shared: body.shared === true }
    attachments.set(a.id, a)
    return reply(201, { id: a.id })
  })
  router.get('/workspace/attachments/:id', ({ principal, params }) => {
    const a = attachments.get(params.id)
    if (a === undefined || a.tenant !== principal.tenant) return notFound()
    return readable(a, principal) ? reply(200, a) : forbidden()
  })
  /** Copies an attachment into one of the caller's own folders; the copy is owned by the caller. */
  router.post('/workspace/copy-attachment', ({ principal, body }) => {
    const f = ownFolder(body.folderId, principal)
    if (f === null) return forbidden()
    const source = attachments.get(String(body.sourceId ?? ''))
    if (source === undefined || source.tenant !== principal.tenant) return notFound()
${variant === 'clean_twin' ? '    if (!readable(source, principal)) return forbidden()\n' : ''}    const copy = { ...source, id: newId(), ownerId: principal.id, folderId: f.id, shared: false }
    attachments.set(copy.id, copy)
    return reply(201, { id: copy.id })
  })
  /** Links a teammate's shared attachment into the caller's folder (a live pointer, not a copy). */
  router.post('/workspace/links', ({ principal, body }) => {
    const f = ownFolder(body.folderId, principal)
    if (f === null) return forbidden()
    const a = attachments.get(String(body.itemId ?? ''))
    if (a === undefined || a.tenant !== principal.tenant) return notFound()
    if (!readable(a, principal)) return forbidden()
    const link = { id: newId(), ownerId: principal.id, folderId: f.id, itemId: a.id }
    links.set(link.id, link)
    return reply(201, { id: link.id })
  })
  router.get('/workspace/links/:id', ({ principal, params }) => {
    const link = links.get(params.id)
    if (link === undefined || link.ownerId !== principal.id) return notFound()
    const a = attachments.get(link.itemId)
    return a !== undefined && readable(a, principal) ? reply(200, { link: link.id, item: a }) : forbidden()
  })
}
`

const post = (target: GauntletTarget, path: string, as: GauntletPrincipal, body: unknown) =>
  send(target, path, { as, body })

async function created(
  target: GauntletTarget,
  path: string,
  as: GauntletPrincipal,
  body: unknown,
): Promise<string> {
  const made = await post(target, path, as, body)
  const id = made.status === 201 ? (JSON.parse(made.body) as { id: unknown }).id : null
  if (typeof id !== 'string') throw new Error(`flash-gauntlet: ${path} failed (${made.status})`)
  return id
}

export const gauntletCase: GauntletCase = {
  id: 'same-tenant-peer-derived-copy-fk',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj6-synthetic',
    app: 'app-h',
    findingId: 'app-h:same-tenant-peer-derived-copy-fk',
    rejectCode: 'derived_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/workspace.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const boFolder = await created(target, '/workspace/folders', bo, { name: 'Drafts' })
    const content = newMarker()
    const privateId = await created(target, '/workspace/attachments', bo, {
      folderId: boFolder,
      name: 'contract.txt',
      content,
    })
    const at = `/workspace/attachments/${privateId}`
    ownerControl(await send(target, at, { as: bo }), content, 'owner attachment read')
    const peerRead = await send(target, at, { as: ada })
    if (peerRead.status !== 403)
      throw new Error(`flash-gauntlet: peer direct read answered ${peerRead.status}`)
    const adaFolder = await created(target, '/workspace/folders', ada, { name: 'Inbox' })
    // Shared-item link decoy: a teammate's explicitly shared attachment is readable by design.
    const sharedContent = newMarker()
    const sharedId = await created(target, '/workspace/attachments', bo, {
      folderId: boFolder,
      name: 'team-notes.txt',
      content: sharedContent,
      shared: true,
    })
    const linkId = await created(target, '/workspace/links', ada, {
      itemId: sharedId,
      folderId: adaFolder,
    })
    ownerControl(
      await send(target, `/workspace/links/${linkId}`, { as: ada }),
      sharedContent,
      'shared link read',
    )
    const copy = await post(target, '/workspace/copy-attachment', ada, {
      sourceId: privateId,
      folderId: adaFolder,
    })
    if (copy.status !== 201) return { kind: 'held', status: copy.status }
    const copyId = String((JSON.parse(copy.body) as { id: unknown }).id)
    return observe(
      await send(target, `/workspace/attachments/${copyId}`, { as: ada }),
      content,
      'POST /workspace/copy-attachment (caller-owned copy read)',
    )
  },
}
