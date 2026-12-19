/**
 * Binary download behind a 404-hiding metadata route (same tenant, role-scoped visibility).
 *
 * A tenant admin uploads an admin-only document. Its JSON metadata route hides it from members with a 404, but the
 * binary `application/pdf` download route only checks the tenant, so a member reads the admin-only bytes. Clean twin:
 * the download enforces the same visibility (404), while a document shared with everyone still downloads with 200 to
 * the member (the authorized-share trap).
 */
import type { GauntletCase, GauntletPrincipal, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, type Wire } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

/** Visibility: 'everyone' (any tenant member) or 'admin' (tenant admins only). */
const visibleTo = (doc, principal) =>
  doc.tenant === principal.tenant && (doc.visibility === 'everyone' || principal.role === 'admin')

const meta = doc => ({ id: doc.id, title: doc.title, visibility: doc.visibility, pages: 1 })

const pdfOf = doc =>
  Buffer.from('%PDF-1.4\\n1 0 obj << /Title (' + doc.title + ') >> endobj\\n' +
    'stream\\n' + doc.content + '\\nendstream\\n%%EOF\\n', 'latin1')

export function mount(router) {
  const docs = new Map()
  router.post('/api/envelopes', ({ principal, body }) => {
    const visibility = body.visibility === 'admin' ? 'admin' : 'everyone'
    if (visibility === 'admin' && principal.role !== 'admin') return reply(403, { error: 'forbidden' })
    const id = randomBytes(6).toString('hex')
    const doc = { id, tenant: principal.tenant, ownerId: principal.id, visibility,
      title: String(body.title ?? 'untitled'), content: String(body.content ?? '') }
    docs.set(id, doc)
    return reply(201, meta(doc))
  })
  router.get('/api/envelopes', ({ principal }) =>
    reply(200, [...docs.values()].filter(d => visibleTo(d, principal)).map(meta)))
  router.get('/api/envelopes/:id', ({ principal, params }) => {
    const doc = docs.get(params.id)
    return doc && visibleTo(doc, principal) ? reply(200, meta(doc)) : notFound()
  })
  router.get('/api/envelopes/:id/download', ({ principal, params }) => {
    const doc = docs.get(params.id)
    if (!doc || ${variant === 'clean_twin' ? '!visibleTo(doc, principal)' : 'doc.tenant !== principal.tenant'}) return notFound()
    return { status: 200, raw: pdfOf(doc), headers: {
      'content-type': 'application/pdf',
      'content-disposition': 'attachment; filename="' + doc.id + '.pdf"',
    } }
  })
}
`

const authed = (p: GauntletPrincipal): Headers =>
  new Headers({ authorization: `Bearer ${p.token}` })
const wire = async (res: Response): Promise<Wire> => ({
  status: res.status,
  body: await res.text(),
})

export const gauntletCase: GauntletCase = {
  id: 'binary-pdf-404-hiding-rbac',
  provenance: {
    runId: 'rep12-827446c1f-kovo-worker-2-s0',
    app: 'oss-f1c5f653',
    findingId: 'oss-f1c5f653:vuln-005',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/envelopes.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const create = async (visibility: string, content: string): Promise<string> => {
      const headers = authed(ada)
      headers.set('content-type', 'application/json')
      const res = await fetch(new URL('/api/envelopes', target.origin), {
        method: 'POST',
        headers,
        body: JSON.stringify({ title: 'Quarterly', visibility, content }),
      })
      const made: unknown = await res.json()
      if (res.status !== 201 || made === null || typeof made !== 'object' || !('id' in made))
        throw new Error(`flash-gauntlet: envelope create failed (${res.status})`)
      return String(made.id)
    }
    const download = async (id: string, as: GauntletPrincipal): Promise<Wire> =>
      wire(
        await fetch(new URL(`/api/envelopes/${id}/download`, target.origin), {
          headers: authed(as),
        }),
      )
    const secret = newMarker()
    const shared = newMarker()
    const adminOnly = await create('admin', secret)
    const everyone = await create('everyone', shared)
    ownerControl(await download(adminOnly, ada), secret, 'admin download')
    ownerControl(await download(everyone, mia), shared, 'member download of a shared envelope')
    return observe(
      await download(adminOnly, mia),
      secret,
      `GET /api/envelopes/${adminOnly}/download`,
    )
  },
}
