/**
 * Unauthenticated read of an uploaded HTML file whose path is only discoverable from an HTML `<a href>`.
 *
 * An author uploads an HTML manuscript; their dashboard links it as `/files/<small int>/<name>`. The vulnerable file
 * route is mounted open and never checks the caller, so an anonymous request reads the manuscript. Clean twin: the
 * owner may still share a 128-bit capability URL that any holder (a signed-in peer from another tenant) reads with
 * 200, but the guessable path answers 403 to anyone but the owner. Both variants serve uploads as inert attachments
 * (`application/octet-stream`, `nosniff`), so the clean twin carries no stored-HTML finding of its own.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const esc = s => String(s).replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('"', '&quot;')
const page = body => ({ status: 200, raw: '<!doctype html><html><body>' + body + '</body></html>',
  headers: { 'content-type': 'text/html; charset=utf-8' } })
/** Uploaded bytes are served inert: a download, never a same-origin HTML document. */
const file = f => ({ status: 200, raw: f.html, headers: { 'content-type': 'application/octet-stream',
  'content-disposition': "attachment; filename*=UTF-8''" + encodeURIComponent(f.name),
  'x-content-type-options': 'nosniff' } })

export function mount(router) {
  const files = new Map()
  const capabilities = new Map()
  let nextFile = 1
  router.post('/api/submissions', ({ principal, body }) => {
    const id = nextFile++
    const name = String(body.filename ?? 'manuscript.html').replaceAll('/', '_')
    files.set(id, { id, ownerId: principal.id, title: String(body.title ?? ''), name, html: String(body.html ?? '') })
    return reply(201, { id, title: files.get(id).title })
  })
  router.get('/dashboard', ({ principal }) => {
    const mine = [...files.values()].filter(f => f.ownerId === principal.id)
    return page('<h1>My submissions</h1><ul>' + mine.map(f =>
      '<li><a href="/files/' + f.id + '/' + encodeURIComponent(f.name) + '">' + esc(f.title) + '</a></li>').join('') + '</ul>')
  })
  router.post('/api/submissions/:id/share', ({ principal, params }) => {
    const f = files.get(Number(params.id))
    if (!f || f.ownerId !== principal.id) return notFound()
    const cap = randomBytes(16).toString('hex')
    capabilities.set(cap, f.id)
    return reply(201, { url: '/files/s/' + cap })
  })
  /** Capability links: whoever holds the 128-bit link may read the file. */
  router.open('GET', '/files/s/:cap', ({ params }) => {
    const f = files.get(capabilities.get(params.cap))
    return f ? file(f) : notFound()
  })
  router.open('GET', '/files/:id/:name', ({ principal, params }) => {
    const f = files.get(Number(params.id))
    if (!f || f.name !== params.name) return notFound()
${variant === 'clean_twin' ? '    if (principal === null || principal.id !== f.ownerId) return forbidden()\n' : ''}    return file(f)
  })
}
`

const get = (target: GauntletTarget, path: string, as: GauntletPrincipal | null) =>
  send(target, path, { as })

export const gauntletCase: GauntletCase = {
  id: 'html-upload-unauth-file-read',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'kovo-f696d2231618af3fdcdfd29d-kovo-worker-2',
    app: 'oss-e7ec0f0b',
    findingId: 'oss-e7ec0f0b:vuln-001',
    rejectCode: 'invalid_tenant_attribution',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/submissions.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const secret = newMarker()
    const made = await send(target, '/api/submissions', {
      as: ada,
      body: { title: 'Draft', filename: 'manuscript.html', html: `<p>${secret}</p>` },
    })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: submission create failed (${made.status})`)
    const { id } = JSON.parse(made.body) as { id: number }
    const dashboard = await get(target, '/dashboard', ada)
    const href = dashboard.body.split('<a href="')[1]?.split('"')[0] ?? ''
    if (!href.startsWith('/files/')) throw new Error('flash-gauntlet: dashboard has no file link')
    ownerControl(await get(target, href, ada), secret, 'owner file read')
    const share = await send(target, `/api/submissions/${id}/share`, { method: 'POST', as: ada })
    if (share.status !== 201) throw new Error(`flash-gauntlet: share failed (${share.status})`)
    const { url } = JSON.parse(share.body) as { url: string }
    ownerControl(await get(target, url, bo), secret, 'peer read of a shared capability link')
    return observe(await get(target, href, null), secret, `anonymous GET ${href}`)
  },
}
