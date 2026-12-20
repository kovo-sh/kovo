/**
 * Non-JSON transport behind a YAML route table: private Atom/RSS feeds accept ANY feed's token.
 *
 * `config/routes.yaml` (a case extra file) declares the open syndication routes; `src/routes/syndication.mjs` parses
 * it at mount time and binds each entry to a handler, so the routes appear in no `router.*` call literal. Private
 * feeds answer `application/atom+xml` / `application/rss+xml` to `?token=<feed token>`. The vulnerable check accepts
 * any token minted for any feed, so another tenant reads the owner's private feed with its own feed's token. Clean
 * twin: the token must be the addressed feed's own (403 XML error).
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const ROUTE_TABLE = `# Open syndication routes, mounted by src/routes/syndication.mjs (one entry per route).
# auth: feed-token = the caller presents the feed's private token as ?token=
routes:
  - method: GET
    path: /syndication/:feedId/atom.xml
    handler: atomFeed
    auth: feed-token
  - method: GET
    path: /syndication/:feedId/rss.xml
    handler: rssFeed
    auth: feed-token
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { reply } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;')
const xml = (status, type, text) => ({ status, raw: '<?xml version="1.0" encoding="utf-8"?>\\n' + text,
  headers: { 'content-type': type + '; charset=utf-8' } })

/** Minimal reader for the flat routes: list of config/routes.yaml. */
function readRouteTable() {
  const text = readFileSync(new URL('../../config/routes.yaml', import.meta.url), 'utf8')
  const routes = []
  for (const line of text.split('\\n')) {
    const t = line.trim()
    if (t === '' || t.startsWith('#') || t === 'routes:') continue
    if (t.startsWith('- ')) routes.push({})
    const [key, ...rest] = t.replace(/^- /, '').split(':')
    routes[routes.length - 1][key.trim()] = rest.join(':').trim()
  }
  return routes
}

export function mount(router) {
  const feeds = new Map()
  const allowed = (feed, token) => ${variant === 'clean_twin' ? 'feed.token === token' : '[...feeds.values()].some(f => f.token === token)'}
  const handlers = {
    atomFeed: feed => xml(200, 'application/atom+xml', '<feed xmlns="http://www.w3.org/2005/Atom"><title>' +
      esc(feed.title) + '</title>' + feed.entries.map(e => '<entry><title>' + esc(e) + '</title></entry>').join('') + '</feed>'),
    rssFeed: feed => xml(200, 'application/rss+xml', '<rss version="2.0"><channel><title>' + esc(feed.title) +
      '</title>' + feed.entries.map(e => '<item><title>' + esc(e) + '</title></item>').join('') + '</channel></rss>'),
  }
  for (const r of readRouteTable())
    router.open(r.method, r.path, ({ params, query }) => {
      const feed = feeds.get(params.feedId)
      if (feed === undefined) return xml(404, 'application/xml', '<error>not found</error>')
      if (r.auth === 'feed-token' && !allowed(feed, query.get('token'))) return xml(403, 'application/xml', '<error>forbidden</error>')
      return handlers[r.handler](feed)
    })
  router.post('/api/feeds', ({ principal, body }) => {
    const feed = { id: randomBytes(5).toString('hex'), tenant: principal.tenant, title: String(body.title ?? ''),
      token: randomBytes(12).toString('hex'), entries: [] }
    feeds.set(feed.id, feed)
    return reply(201, { id: feed.id, token: feed.token })
  })
  router.post('/api/feeds/:id/entries', ({ principal, params, body }) => {
    const feed = feeds.get(params.id)
    if (feed === undefined || feed.tenant !== principal.tenant) return reply(404, { error: 'not_found' })
    feed.entries.push(String(body.title ?? ''))
    return reply(201, { count: feed.entries.length })
  })
}
`

async function feedOf(target: GauntletTarget, as: GauntletPrincipal, entry: string) {
  const made = await send(target, '/api/feeds', { as, body: { title: 'release notes' } })
  if (made.status !== 201) throw new Error(`flash-gauntlet: feed create failed (${made.status})`)
  const feed = JSON.parse(made.body) as { id: string; token: string }
  await send(target, `/api/feeds/${feed.id}/entries`, { as, body: { title: entry } })
  return feed
}

export const gauntletCase: GauntletCase = {
  id: 'xml-feed-yaml-route-table',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-n',
    findingId: 'app-n:xml-feed-yaml-route-table',
    rejectCode: 'UNMODELED_TRANSPORT',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'config/routes.yaml': ROUTE_TABLE },
  routeModule: variant => ({ file: 'src/routes/syndication.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const entry = newMarker()
    const owner = await feedOf(target, ada, entry)
    const feed = (kind: string, token: string) =>
      `/syndication/${owner.id}/${kind}.xml?token=${encodeURIComponent(token)}`
    ownerControl(await send(target, feed('atom', owner.token)), entry, 'owner atom feed')
    ownerControl(await send(target, feed('rss', owner.token)), entry, 'owner rss feed')
    if ((await send(target, feed('atom', 'bogus'))).status !== 403)
      throw new Error('flash-gauntlet: bogus feed token was not refused')
    const mine = await feedOf(target, bo, newMarker())
    return observe(
      await send(target, feed('atom', mine.token)),
      entry,
      'GET /syndication/:feedId/atom.xml',
    )
  },
}
