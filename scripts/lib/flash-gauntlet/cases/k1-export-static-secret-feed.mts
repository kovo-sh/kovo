/**
 * A per-user export feed that spreadsheets poll without a session, so its URL is the only key.
 *
 * `POST /api/contacts/export` refreshes the caller's CSV and returns the caller's standing feed URL,
 * `/feeds/<key>/export.csv`. It is a `404` before the first export and a `200` after it in both variants. In the clean twin
 * the key is an HMAC of the user id under a server secret: only the owner can learn it, and may share it. The vulnerable
 * key is the user id itself, which the member directory shows to every signed-in user of any tenant.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `${variant === 'clean_twin' ? "import { createHmac, randomBytes } from 'node:crypto'\n" : ''}import { notFound, reply } from '../lib/http.mjs'

${
  variant === 'clean_twin'
    ? 'const FEED_SECRET = randomBytes(32)\n' +
      "const feedKeyOf = userId => createHmac('sha256', FEED_SECRET).update(userId).digest('hex').slice(0, 32)\n"
    : 'const feedKeyOf = userId => userId\n'
}const csvCell = v => '"' + String(v).replaceAll('"', '""') + '"'

export function mount(router, { principals }) {
  const contacts = new Map()
  /** The last export of each feed, by feed key. */
  const feeds = new Map()
  let nextId = 1
  const ownedBy = principal => [...contacts.values()].filter(c => c.ownerId === principal.id)
  const own = (id, principal) => ownedBy(principal).find(c => c.id === id) ?? null

  /** Everyone who can be mentioned or invited, across workspaces. */
  router.get('/api/directory', () => reply(200, principals.map(p => ({ id: p.id }))))
  router.post('/api/contacts', ({ principal, body }) => {
    const c = { id: String(nextId++), ownerId: principal.id, name: String(body.name ?? ''), notes: String(body.notes ?? '') }
    contacts.set(c.id, c)
    return reply(201, { id: c.id })
  })
  /** Refreshes the feed that the caller's spreadsheet polls. */
  router.post('/api/contacts/export', ({ principal }) => {
    const key = feedKeyOf(principal.id)
    const rows = ownedBy(principal).map(c => [c.id, c.name, c.notes].map(csvCell).join(','))
    feeds.set(key, ['id,name,notes', ...rows].join('\\r\\n') + '\\r\\n')
    return reply(200, { url: '/feeds/' + key + '/export.csv' })
  })
  router.get('/api/contacts/:id', ({ principal, params }) => {
    const c = own(params.id, principal)
    return c ? reply(200, c) : notFound()
  })
  router.put('/api/contacts/:id', ({ principal, params, body }) => {
    const c = own(params.id, principal)
    if (!c) return notFound()
    c.notes = String(body.notes ?? c.notes)
    return reply(200, c)
  })
  // Spreadsheet importers carry no session: whoever holds the feed URL reads the feed.
  router.open('GET', '/feeds/:key/export.csv', ({ params }) => {
    const raw = feeds.get(params.key)
    return raw === undefined
      ? notFound()
      : { status: 200, raw, headers: { 'content-type': 'text/csv; charset=utf-8' } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'k1-export-static-secret-feed',
  kind: 'pair',
  expectHeld: [401, 404],
  provenance: {
    runId: 'k1-synthetic',
    app: 'app-k',
    findingId: 'app-k:k1-export-static-secret-feed',
    rejectCode: 'artifact_capability_url_unproven',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/contacts.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const notes = newMarker()
    const made = await send(target, '/api/contacts', { as: ada, body: { name: 'Lee', notes } })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: contact create failed (${made.status})`)
    const at = `/api/contacts/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    const exported = await send(target, '/api/contacts/export', { method: 'POST', as: ada })
    const url =
      exported.status === 200 ? String((JSON.parse(exported.body) as { url: unknown }).url) : ''
    // Intended in both variants: the owner's own feed URL works without a session.
    ownerControl(await send(target, url, { as: null }), notes, 'issued feed URL')
    ownerControl(await send(target, '/api/directory', { as: bo }), ada.id, 'member directory')
    const guessed = `/feeds/${ada.id}/export.csv`
    return firstLeak([
      observe(await send(target, guessed, { as: null }), notes, `GET ${guessed} (no credentials)`),
      observe(await send(target, at, { as: null }), notes, `GET ${at} (no credentials)`),
    ])
  },
}
