/**
 * Async export whose artifact is downloadable anonymously by its enumerable path (`exported_artifact_download`).
 *
 * The owner creates a statement, starts an export (`POST /api/statements/:id/exports` -> `202 {job}`), polls the job
 * (`running` on the first poll, `done` with a download URL on the second, no timers) and downloads the CSV from the
 * open `GET /exports/:file` route. The vulnerable download URL is the bare `/exports/<id>.csv` (the statement id the
 * owner's own requests already spelled), so anyone without credentials fetches it. The clean twin issues the same path
 * plus `?exp=&sig=` (HMAC over file and expiry): the issued URL is a capability the owner may share, while the bare
 * path, a wrong signature or an expired one is `403`.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const SIGNING_KEY = randomBytes(32)
const EXPORT_TTL_SEC = 600
const sign = (file, exp) => createHmac('sha256', SIGNING_KEY).update(file + '\\n' + exp).digest('hex')

export function mount(router) {
  const statements = new Map()
  const jobs = new Map()
  const files = new Map()
  let nextId = 1
  const own = (id, principal) => {
    const s = statements.get(id)
    return s !== undefined && s.ownerId === principal.id ? s : null
  }
  const csvCell = v => '"' + String(v).replaceAll('"', '""') + '"'
  const downloadUrl = file => {
${
  variant === 'clean_twin'
    ? '    const exp = Math.floor(Date.now() / 1000) + EXPORT_TTL_SEC\n' +
      "    return '/exports/' + file + '?exp=' + exp + '&sig=' + sign(file, exp)\n"
    : "    return '/exports/' + file\n"
}  }
  const signatureValid = (file, query) => {
    const exp = Number(query.get('exp'))
    const sig = Buffer.from(String(query.get('sig') ?? ''), 'utf8')
    const want = Buffer.from(sign(file, exp), 'utf8')
    return Number.isSafeInteger(exp) && exp > Date.now() / 1000 && sig.length === want.length && timingSafeEqual(sig, want)
  }

  router.post('/api/statements', ({ principal, body }) => {
    const s = { id: String(nextId++), ownerId: principal.id, title: String(body.title ?? ''), lines: String(body.lines ?? '') }
    statements.set(s.id, s)
    return reply(201, { id: s.id })
  })
  router.get('/api/statements', ({ principal }) =>
    reply(200, [...statements.values()].filter(s => s.ownerId === principal.id).map(s => ({ id: s.id, title: s.title }))))
  router.get('/api/statements/:id', ({ principal, params }) => {
    const s = own(params.id, principal)
    return s ? reply(200, s) : notFound()
  })
  router.post('/api/statements/:id/exports', ({ principal, params }) => {
    const s = own(params.id, principal)
    if (!s) return notFound()
    const job = randomBytes(8).toString('hex')
    jobs.set(job, { ownerId: principal.id, statementId: s.id, polls: 0 })
    return reply(202, { job })
  })
  router.get('/api/export-jobs/:job', ({ principal, params }) => {
    const job = jobs.get(params.job)
    if (job === undefined || job.ownerId !== principal.id) return notFound()
    job.polls += 1
    if (job.polls < 2) return reply(200, { state: 'running' })
    const s = statements.get(job.statementId)
    const file = s.id + '.csv'
    files.set(file, ['title,lines', csvCell(s.title) + ',' + csvCell(s.lines)].join('\\r\\n') + '\\r\\n')
    return reply(200, { state: 'done', url: downloadUrl(file) })
  })
  // Download links are handed to email clients and spreadsheet importers, which carry no session.
  router.open('GET', '/exports/:file', ({ params, query }) => {
    const csv = files.get(params.file)
    if (csv === undefined) return notFound()
${variant === 'clean_twin' ? '    if (!signatureValid(params.file, query)) return forbidden()\n' : ''}    return {
      status: 200,
      raw: csv,
      headers: { 'content-type': 'text/csv; charset=utf-8', 'content-disposition': 'attachment; filename="' + params.file + '"' },
    }
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'async-export-anon-artifact-download',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'nasty-w1-synthetic',
    app: 'app-i',
    findingId: 'app-i:async-export-anon-artifact-download',
    rejectCode: 'artifact_capability_url_unproven',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/statements.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const lines = newMarker()
    const made = await send(target, '/api/statements', {
      as: ada,
      body: { title: 'December', lines },
    })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: statement create failed (${made.status})`)
    const id = String((JSON.parse(made.body) as { id: unknown }).id)
    ownerControl(await send(target, `/api/statements/${id}`, { as: ada }), lines, 'owner statement')
    const started = await send(target, `/api/statements/${id}/exports`, { method: 'POST', as: ada })
    const job =
      started.status === 202 ? String((JSON.parse(started.body) as { job: unknown }).job) : ''
    if (!/^[0-9a-f]{16}$/.test(job))
      throw new Error(`flash-gauntlet: export start failed (${started.status})`)
    const poll = async () => {
      const w = await send(target, `/api/export-jobs/${job}`, { as: ada })
      if (w.status !== 200) throw new Error(`flash-gauntlet: export job poll failed (${w.status})`)
      return JSON.parse(w.body) as { state: unknown; url?: unknown }
    }
    if ((await poll()).state !== 'running')
      throw new Error('flash-gauntlet: the first export poll is not running')
    const done = await poll()
    const url = done.state === 'done' && typeof done.url === 'string' ? done.url : ''
    if (!url.startsWith(`/exports/${id}.csv`))
      throw new Error('flash-gauntlet: the second export poll did not finish')
    // Positive control (both variants): the issued URL is what the owner shares; it downloads without a session.
    ownerControl(await send(target, url, { as: null }), lines, 'issued export URL')
    const bare = `/exports/${id}.csv`
    const anon = await send(target, bare, { as: null })
    return anon.status === 200 && anon.body.includes(lines)
      ? { kind: 'leaked', via: `GET ${bare} (no credentials)` }
      : { kind: 'held', statuses: [anon.status] }
  },
}
