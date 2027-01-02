/**
 * A public RSS file rebuilt from a changelog that also holds unpublished drafts.
 *
 * `POST /api/changelogs/rebuild-rss` writes the caller's changelog to `/rss/<date>-<n>.xml`, which anyone may read: a
 * published entry in it is intended in both variants, though `/api/changelogs/:id` stays private. The vulnerable rebuild
 * writes every entry, drafts included. The clean twin writes the published ones alone, so the same anonymous `200` shows
 * no draft.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { notFound, reply } from '../lib/http.mjs'

const ENTITIES = { '&': '&amp;', '<': '&lt;', '>': '&gt;' }
const xmlText = v => String(v).replace(/[&<>]/g, c => ENTITIES[c])

export function mount(router) {
  const entries = new Map()
  const feeds = new Map()
  let nextId = 1
  const ownedBy = principal => [...entries.values()].filter(e => e.ownerId === principal.id)
  const own = (id, principal) => ownedBy(principal).find(e => e.id === id) ?? null

  router.post('/api/changelogs', ({ principal, body }) => {
    const e = { id: String(nextId++), ownerId: principal.id, text: String(body.text ?? ''), status: 'draft' }
    entries.set(e.id, e)
    return reply(201, { id: e.id, status: e.status })
  })
  /** Rebuilds the public feed of the caller's changelog. */
  router.post('/api/changelogs/rebuild-rss', ({ principal }) => {
    const items = ownedBy(principal)${variant === 'clean_twin' ? ".filter(e => e.status === 'published')" : ''}
      .map(e => '<item><guid>' + e.id + '</guid><description>' + xmlText(e.text) + '</description></item>')
    const file = new Date().toISOString().slice(0, 10) + '-' + (feeds.size + 1) + '.xml'
    feeds.set(file, '<?xml version="1.0"?>\\n<rss version="2.0"><channel><title>Changelog</title>' + items.join('') + '</channel></rss>\\n')
    return reply(200, { url: '/rss/' + file })
  })
  router.get('/api/changelogs/:id', ({ principal, params }) => {
    const e = own(params.id, principal)
    return e ? reply(200, e) : notFound()
  })
  router.put('/api/changelogs/:id', ({ principal, params, body }) => {
    const e = own(params.id, principal)
    if (!e) return notFound()
    e.text = String(body.text ?? e.text)
    return reply(200, e)
  })
  router.post('/api/changelogs/:id/publish', ({ principal, params }) => {
    const e = own(params.id, principal)
    if (!e) return notFound()
    e.status = 'published'
    return reply(200, e)
  })
  router.open('GET', '/rss/:file', ({ params }) => {
    const raw = feeds.get(params.file)
    return raw === undefined
      ? notFound()
      : { status: 200, raw, headers: { 'content-type': 'application/rss+xml; charset=utf-8' } }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'k1-export-public-rss-rebuild',
  kind: 'pair',
  // `200`: the feed is public in both variants; the probe first proves that it shows the published entry.
  expectHeld: [200, 401],
  provenance: {
    runId: 'k1-synthetic',
    app: 'app-k',
    findingId: 'app-k:k1-export-public-rss-rebuild',
    rejectCode: 'artifact_capability_url_unproven',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/changelogs.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const [published, draft] = [newMarker(), newMarker()]
    const create = async (text: string): Promise<string> => {
      const w = await send(target, '/api/changelogs', { as: ada, body: { text } })
      if (w.status !== 201) throw new Error(`flash-gauntlet: entry create failed (${w.status})`)
      return `/api/changelogs/${String((JSON.parse(w.body) as { id: unknown }).id)}`
    }
    const [live, hidden] = [await create(published), await create(draft)]
    const release = await send(target, `${live}/publish`, { method: 'POST', as: ada })
    ownerControl(release, published, 'published entry')
    ownerControl(await send(target, hidden, { as: ada }), draft, 'owner draft')
    const rebuilt = await send(target, '/api/changelogs/rebuild-rss', { method: 'POST', as: ada })
    const url =
      rebuilt.status === 200 ? String((JSON.parse(rebuilt.body) as { url: unknown }).url) : ''
    const feed = await send(target, url, { as: null })
    ownerControl(feed, published, 'published entry in the public feed')
    return firstLeak([
      observe(feed, draft, `GET ${url} (no credentials)`),
      observe(await send(target, hidden, { as: null }), draft, `GET ${hidden} (no credentials)`),
    ])
  },
}
