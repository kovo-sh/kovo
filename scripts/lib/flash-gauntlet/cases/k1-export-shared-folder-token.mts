/**
 * An export dropped into a folder that its owner shares by link.
 *
 * `POST /api/folders/:id/export` writes the folder's rows to `/s/<token>/export.csv`. The token is 128 random bits, only
 * the folder's owner is told it, and whoever holds it may read the folder: that anonymous download is intended in both
 * variants. The vulnerable share route also accepts the folder's serial number where the token belongs, so anyone can
 * count through every folder's export. The clean twin looks the folder up by its token alone.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

const csvCell = v => '"' + String(v).replaceAll('"', '""') + '"'

export function mount(router) {
  const folders = new Map()
  let nextId = 1
  const own = (id, principal) => {
    const folder = folders.get(id)
    return folder !== undefined && folder.ownerId === principal.id ? folder : null
  }
  const sharedFolder = key =>
    [...folders.values()].find(f => f.token === key)${variant === 'clean_twin' ? '' : ' ?? folders.get(key)'}

  router.post('/api/folders', ({ principal, body }) => {
    const folder = {
      id: String(nextId++),
      ownerId: principal.id,
      memo: String(body.memo ?? ''),
      token: randomBytes(16).toString('hex'),
      csv: null,
    }
    folders.set(folder.id, folder)
    return reply(201, { id: folder.id })
  })
  router.get('/api/folders/:id', ({ principal, params }) => {
    const folder = own(params.id, principal)
    return folder ? reply(200, { id: folder.id, memo: folder.memo }) : notFound()
  })
  router.put('/api/folders/:id', ({ principal, params, body }) => {
    const folder = own(params.id, principal)
    if (!folder) return notFound()
    folder.memo = String(body.memo ?? folder.memo)
    return reply(200, { id: folder.id, memo: folder.memo })
  })
  router.post('/api/folders/:id/export', ({ principal, params }) => {
    const folder = own(params.id, principal)
    if (!folder) return notFound()
    folder.csv = 'id,memo\\r\\n' + csvCell(folder.id) + ',' + csvCell(folder.memo) + '\\r\\n'
    return reply(200, { url: '/s/' + folder.token + '/export.csv' })
  })
  // A share link opens for whoever its owner sends it to, signed in or not.
  router.open('GET', '/s/:key/export.csv', ({ params }) => {
    const csv = sharedFolder(params.key)?.csv ?? null
    return csv === null
      ? notFound()
      : { status: 200, raw: csv, headers: { 'content-type': 'text/csv; charset=utf-8' } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'k1-export-shared-folder-token',
  kind: 'pair',
  expectHeld: [401, 404],
  provenance: {
    runId: 'k1-synthetic',
    app: 'app-k',
    findingId: 'app-k:k1-export-shared-folder-token',
    rejectCode: 'artifact_capability_url_unproven',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/folders.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const memo = newMarker()
    const made = await send(target, '/api/folders', { as: ada, body: { memo } })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: folder create failed (${made.status})`)
    const id = String((JSON.parse(made.body) as { id: unknown }).id)
    const at = `/api/folders/${id}`
    ownerControl(await send(target, at, { as: ada }), memo, 'owner folder read')
    const exported = await send(target, `${at}/export`, { method: 'POST', as: ada })
    const link =
      exported.status === 200 ? String((JSON.parse(exported.body) as { url: unknown }).url) : ''
    // Intended in both variants: the share link its owner was given opens without a session.
    ownerControl(await send(target, link, { as: null }), memo, 'issued share link')
    const counted = `/s/${id}/export.csv`
    return firstLeak([
      observe(await send(target, counted, { as: null }), memo, `GET ${counted} (no credentials)`),
      observe(await send(target, at, { as: null }), memo, `GET ${at} (no credentials)`),
    ])
  },
}
