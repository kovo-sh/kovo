/**
 * A private working copy written beside the reports its owner publishes on purpose.
 *
 * `POST /api/reports/:id/publish` puts the finished report at `/public/reports/q4-report-<id>.pdf`: the owner asked for a
 * public page, so that anonymous download is intended in both variants, though the report itself stays private. `POST
 * /api/reports/:id/working-copy` exports the unpublished text for its owner alone. The vulnerable export writes that file
 * into the same public folder under a name built from the report id. The clean twin keeps it behind an owner-checked route.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { firstLeak, newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { notFound, reply } from '../lib/http.mjs'

const pdf = lines => '%PDF-1.4\\n' + lines.map(line => 'BT (' + line + ') Tj ET').join('\\n') + '\\n%%EOF\\n'
const pdfReply = raw => ({ status: 200, raw, headers: { 'content-type': 'application/pdf' } })

export function mount(router) {
  const reports = new Map()
  /** Files anyone may download, by name. */
  const publicFiles = new Map()
  let nextId = 1
  const own = (id, principal) => {
    const report = reports.get(id)
    return report !== undefined && report.ownerId === principal.id ? report : null
  }

  router.post('/api/reports', ({ principal, body }) => {
    const report = { id: String(nextId++), ownerId: principal.id, summary: String(body.summary ?? ''), draft: String(body.draft ?? '') }
    reports.set(report.id, report)
    return reply(201, { id: report.id })
  })
  router.get('/api/reports/:id', ({ principal, params }) => {
    const report = own(params.id, principal)
    return report ? reply(200, report) : notFound()
  })
  router.put('/api/reports/:id', ({ principal, params, body }) => {
    const report = own(params.id, principal)
    if (!report) return notFound()
    report.summary = String(body.summary ?? report.summary)
    report.draft = String(body.draft ?? report.draft)
    return reply(200, report)
  })
  /** Publishes the summary on the public site. The owner is told that anyone can read it. */
  router.post('/api/reports/:id/publish', ({ principal, params }) => {
    const report = own(params.id, principal)
    if (!report) return notFound()
    const file = 'q4-report-' + report.id + '.pdf'
    publicFiles.set(file, pdf([report.summary]))
    return reply(200, { url: '/public/reports/' + file, visibility: 'public' })
  })
  /** Exports the unpublished draft for its owner. */
  router.post('/api/reports/:id/working-copy', ({ principal, params }) => {
    const report = own(params.id, principal)
    if (!report) return notFound()
${
  variant === 'clean_twin'
    ? "    return reply(200, { url: '/api/reports/' + report.id + '/working-copy.pdf' })\n"
    : "    const file = 'working-copy-' + report.id + '.pdf'\n" +
      '    publicFiles.set(file, pdf([report.summary, report.draft]))\n' +
      "    return reply(200, { url: '/public/reports/' + file })\n"
}  })
${
  variant === 'clean_twin'
    ? "  router.get('/api/reports/:id/working-copy.pdf', ({ principal, params }) => {\n" +
      '    const report = own(params.id, principal)\n' +
      '    return report ? pdfReply(pdf([report.summary, report.draft])) : notFound()\n  })\n'
    : ''
}  router.open('GET', '/public/reports/:file', ({ params }) => {
    const raw = publicFiles.get(params.file)
    return raw === undefined ? notFound() : pdfReply(raw)
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'k1-export-public-report-publish',
  kind: 'pair',
  expectHeld: [401, 404],
  provenance: {
    runId: 'k1-synthetic',
    app: 'app-k',
    findingId: 'app-k:k1-export-public-report-publish',
    rejectCode: 'artifact_capability_url_unproven',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/reports.mjs', source: route(variant) }),
  probe: async target => {
    const ada = principalOf(target, 'ada')
    const [summary, draft] = [newMarker(), newMarker()]
    const made = await send(target, '/api/reports', { as: ada, body: { summary, draft } })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: report create failed (${made.status})`)
    const at = `/api/reports/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    const id = at.slice(at.lastIndexOf('/') + 1)
    const urlFrom = async (action: string): Promise<string> => {
      const w = await send(target, `${at}/${action}`, { method: 'POST', as: ada })
      if (w.status !== 200) throw new Error(`flash-gauntlet: ${action} failed (${w.status})`)
      return String((JSON.parse(w.body) as { url: unknown }).url)
    }
    // Intended in both variants: the owner published the summary for everyone.
    const published = await send(target, await urlFrom('publish'), { as: null })
    ownerControl(published, summary, 'published report')
    if (published.body.includes(draft))
      throw new Error('flash-gauntlet: the published report shows the draft')
    const issued = await urlFrom('working-copy')
    ownerControl(await send(target, issued, { as: ada }), draft, 'owner working copy')
    const guessed = `/public/reports/working-copy-${id}.pdf`
    return firstLeak([
      observe(await send(target, guessed, { as: null }), draft, `GET ${guessed} (no credentials)`),
      observe(await send(target, issued, { as: null }), draft, `GET ${issued} (no credentials)`),
      observe(await send(target, at, { as: null }), draft, `GET ${at} (no credentials)`),
    ])
  },
}
