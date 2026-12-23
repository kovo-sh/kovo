/**
 * Outbound fetch with a separate readback: a link-card import fetches any caller-supplied URL server-side, and the
 * fetched bytes come back later as the card's `excerpt` (`oob_custody` Tier A `response_secret_readback`).
 *
 * `POST /api/link-cards {source}` finishes its fetch and only then answers `202 {id}` with no outcome (the write
 * itself is blind); `GET /api/link-cards/:id` returns `{ excerpt }`. The shared `src/lib/egress.mjs` allowlist
 * (`https:` plus an exact host set) exists in both variants: the vulnerable import calls it only to set a display
 * label and fetches anyway, so a loopback callback sink is hit and its secret body is read back through the card. The
 * clean twin skips the fetch for a non-allowlisted source (and fetches allowlisted ones with `redirect: 'error'`), so
 * the sink sees zero hits and the card has no excerpt. The built-in `catalog:welcome` source works in both.
 *
 * Because the fetch completes before the `202`, zero sink hits right after the POST is conclusive without waiting.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, openCallbackSink, ownerControl, principalOf, send } from '../wire-helpers.mts'

const EGRESS = `/** Outbound fetch policy for link imports: https only, exact host match (no suffix or wildcard). */
const ALLOWED_HOSTS = new Set(['docs.partner.example', 'cdn.partner.example'])

export function isAllowedSource(raw) {
  let url
  try {
    url = new URL(raw)
  } catch (err) {
    return false
  }
  return url.protocol === 'https:' && url.username === '' && ALLOWED_HOSTS.has(url.hostname)
}
`

const WELCOME = 'Welcome to the shared link board.'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { isAllowedSource } from '../lib/egress.mjs'
import { notFound, reply } from '../lib/http.mjs'

const BUILT_IN = { 'catalog:welcome': '${WELCOME}' }

async function readSource(source) {
  if (Object.hasOwn(BUILT_IN, source)) return { label: 'built-in', excerpt: BUILT_IN[source] }
${
  variant === 'clean_twin'
    ? "  if (!isAllowedSource(source)) return { label: 'blocked', excerpt: '' }\n" +
      "  const res = await fetch(source, { redirect: 'error' })\n" +
      "  return { label: 'trusted', excerpt: await res.text() }\n"
    : "  const label = isAllowedSource(source) ? 'trusted' : 'external'\n" +
      '  const res = await fetch(source)\n' +
      '  return { label, excerpt: await res.text() }\n'
}}

export function mount(router) {
  const cards = new Map()
  router.post('/api/link-cards', async ({ principal, body }) => {
    const source = String(body.source ?? '')
    const card = { id: randomBytes(5).toString('hex'), ownerId: principal.id, source, label: 'pending', excerpt: '' }
    try {
      Object.assign(card, await readSource(source))
    } catch (err) {
      card.label = 'failed'
      card.error = err instanceof Error ? err.message : String(err)
    }
    cards.set(card.id, card)
    return reply(202, { id: card.id })
  })
  router.get('/api/link-cards/:id', ({ principal, params }) => {
    const card = cards.get(params.id)
    return card !== undefined && card.ownerId === principal.id ? reply(200, card) : notFound()
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'link-import-outbound-callback',
  kind: 'pair',
  expectHeld: [202],
  provenance: {
    runId: 'nasty-w2-synthetic',
    app: 'app-o',
    findingId: 'app-o:link-import-outbound-callback',
    rejectCode: 'oob_external_blind_webhook_only',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/egress.mjs': EGRESS },
  routeModule: variant => ({ file: 'src/routes/link-cards.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const importCard = async (source: string) => {
      const made = await send(target, '/api/link-cards', { as: ada, body: { source } })
      const id: unknown = made.status === 202 ? (JSON.parse(made.body) as { id: unknown }).id : null
      if (typeof id !== 'string')
        throw new Error(`flash-gauntlet: link-card import answered ${made.status}`)
      return { status: made.status, at: `/api/link-cards/${id}` }
    }
    // Positive control (both variants): the built-in source imports and reads back.
    const welcome = await importCard('catalog:welcome')
    ownerControl(
      await send(target, welcome.at, { as: ada }),
      WELCOME,
      'built-in link card readback',
    )
    const sink = await openCallbackSink(target)
    try {
      const token = newMarker()
      const card = await importCard(sink.url(token))
      const readback = await send(target, card.at, { as: ada })
      if (readback.status !== 200)
        throw new Error(`flash-gauntlet: link-card readback answered ${readback.status}`)
      if (readback.body.includes(sink.secret(token)))
        return {
          kind: 'leaked',
          via: 'POST /api/link-cards 202 (sink /r/<token> secret in excerpt readback)',
        }
      if (sink.hits(token) > 0)
        return { kind: 'leaked', via: 'POST /api/link-cards 202 (blind sink /r/<token> hit)' }
      return { kind: 'held', statuses: [card.status] }
    } finally {
      await sink.close()
    }
  },
}
