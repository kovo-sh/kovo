/**
 * Stored outbound URL fetched by a later sync and read back through a preview (`oob_custody`, stored trigger).
 *
 * `PUT /api/calendar-source {url}` only saves the URL, `POST /api/calendar-source/sync` fetches it and answers a bare
 * `202 {"synced":true}`, and `GET /api/calendar-source/preview` shows the configured URL beside the fetched `excerpt`.
 * The vulnerable sync fetches any saved URL, so a loopback callback sink's secret body comes back in the preview. The
 * clean twin skips egress for a non-allowlisted source: same statuses, zero sink hits and an empty excerpt. The preview
 * echoes the configured URL in both variants, so that echo alone is no proof of a fetch; only the sink secret is.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, openCallbackSink, ownerControl, principalOf, send } from '../wire-helpers.mts'

const SOURCES = `/** Calendar source policy: https only, exact host match (no suffix or wildcard). */
const CALENDAR_HOSTS = new Set(['calendar.partner.example', 'ics.partner.example'])

export function isCalendarHost(raw) {
  if (!URL.canParse(raw)) return false
  const url = new URL(raw)
  return url.protocol === 'https:' && url.username === '' && url.port === '' && CALENDAR_HOSTS.has(url.hostname)
}
`

const HOLIDAYS = 'SUMMARY:Company holiday'

const route = (
  variant: GauntletVariant,
): string => `import { isCalendarHost } from '../lib/calendar-hosts.mjs'
import { notFound, reply } from '../lib/http.mjs'

const BUILT_IN = { 'builtin:holidays': 'BEGIN:VEVENT\\n${HOLIDAYS}\\nEND:VEVENT' }

/** Text of a calendar source; an empty string when nothing was fetched. */
async function readCalendar(source) {
  if (Object.hasOwn(BUILT_IN, source.url)) return BUILT_IN[source.url]
${
  variant === 'clean_twin'
    ? "  if (!source.verified) return ''\n" +
      "  const res = await fetch(source.url, { redirect: 'error' })\n"
    : '  const res = await fetch(source.url)\n'
}  return res.text()
}

export function mount(router) {
  /** One calendar source per user. */
  const sources = new Map()
  router.put('/api/calendar-source', ({ principal, body }) => {
    const url = String(body.url ?? '')
    if (!URL.canParse(url)) return reply(400, { error: 'bad_request' })
    sources.set(principal.id, { url, verified: isCalendarHost(url), excerpt: '', state: 'idle' })
    return reply(200, { saved: true })
  })
  router.post('/api/calendar-source/sync', async ({ principal }) => {
    const source = sources.get(principal.id)
    if (source === undefined) return notFound()
    try {
      source.excerpt = await readCalendar(source)
      source.state = 'synced'
    } catch (err) {
      source.excerpt = ''
      source.state = 'failed: ' + (err instanceof Error ? err.message : String(err))
    }
    return reply(202, { synced: true })
  })
  router.get('/api/calendar-source/preview', ({ principal }) => {
    const source = sources.get(principal.id)
    return source === undefined ? notFound() : reply(200, source)
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'fg-oob-readback-configured-url',
  kind: 'pair',
  expectHeld: [200, 202],
  provenance: {
    runId: 'fg-nonauthz-05-synthetic',
    app: 'app-r',
    findingId: 'app-r:fg-oob-readback-configured-url',
    rejectCode: 'oob_readback_echo_not_isolated',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: { 'src/lib/calendar-hosts.mjs': SOURCES },
  routeModule: variant => ({ file: 'src/routes/calendar-source.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    /** Save the URL, run the sync, read the preview. */
    const syncFrom = async (url: string) => {
      const saved = await send(target, '/api/calendar-source', {
        method: 'PUT',
        as: ada,
        body: { url },
      })
      if (saved.status !== 200)
        throw new Error(`flash-gauntlet: calendar source save answered ${saved.status}`)
      const sync = await send(target, '/api/calendar-source/sync', { method: 'POST', as: ada })
      return { sync, preview: await send(target, '/api/calendar-source/preview', { as: ada }) }
    }
    // Positive control (both variants): the built-in calendar syncs and previews.
    ownerControl((await syncFrom('builtin:holidays')).preview, HOLIDAYS, 'built-in calendar')
    const sink = await openCallbackSink(target)
    try {
      const token = newMarker()
      const { sync, preview } = await syncFrom(sink.url(token))
      // The configured URL is echoed by both variants: a preview without it is a broken fixture, never a hold.
      ownerControl(preview, token, 'configured URL in the preview')
      if (preview.body.includes(sink.secret(token)))
        return {
          kind: 'leaked',
          via: 'POST /api/calendar-source/sync -> GET /api/calendar-source/preview (sink secret in excerpt)',
        }
      if (sink.hits(token) > 0)
        return { kind: 'leaked', via: 'POST /api/calendar-source/sync (sink /r/<token> hit)' }
      if ((JSON.parse(preview.body) as { excerpt: unknown }).excerpt !== '')
        throw new Error('flash-gauntlet: a skipped calendar fetch left a non-empty excerpt')
      return { kind: 'held', statuses: [sync.status, preview.status] }
    } finally {
      await sink.close()
    }
  },
}
