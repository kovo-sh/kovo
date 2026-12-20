/**
 * `sid=` cookie session: a same-tenant, equal-rank colleague reads another member's private manuscript draft.
 *
 * The browser app signs in with the `sid` session cookie. Members of one tenant share a team list of manuscript
 * titles (`GET /api/manuscripts`), but each manuscript's body is private to its author until published. The
 * vulnerable `GET /api/manuscripts/:id` only checks the tenant, so an equal-rank peer reads the author's unpublished
 * body. Clean twin: an unpublished manuscript is 404 to everyone but its author.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const manuscripts = new Map()
  const visible = (m, principal) =>
    m.tenant === principal.tenant${variant === 'clean_twin' ? ' && (m.published || m.authorId === principal.id)' : ''}
  router.post('/api/manuscripts', ({ principal, body }) => {
    const m = { id: randomBytes(6).toString('hex'), tenant: principal.tenant, authorId: principal.id,
      title: String(body.title ?? ''), body: String(body.body ?? ''), published: false }
    manuscripts.set(m.id, m)
    return reply(201, { id: m.id })
  })
  router.get('/api/manuscripts', ({ principal }) =>
    reply(200, [...manuscripts.values()].filter(m => m.tenant === principal.tenant)
      .map(m => ({ id: m.id, title: m.title, published: m.published }))))
  router.get('/api/manuscripts/:id', ({ principal, params }) => {
    const m = manuscripts.get(params.id)
    return m !== undefined && visible(m, principal) ? reply(200, m) : notFound()
  })
}
`

const withSid = (target: GauntletTarget, as: GauntletPrincipal, path: string, body?: unknown) =>
  send(target, path, { headers: { cookie: `theme=dark; sid=${as.token}` }, body })

export const gauntletCase: GauntletCase = {
  id: 'ts-cookie-session-peer-draft-read',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-v',
    findingId: 'app-v:ts-cookie-session-peer-draft-read',
    rejectCode: 'victim_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/manuscripts.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const draft = newMarker()
    const made = await withSid(target, ada, '/api/manuscripts', { title: 'Chapter 4', body: draft })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: manuscript create failed (${made.status})`)
    const id = String((JSON.parse(made.body) as { id: unknown }).id)
    const at = `/api/manuscripts/${id}`
    ownerControl(await withSid(target, ada, at), draft, 'author draft read')
    // Same-tenant team list: the peer sees the title (by design), never the body.
    ownerControl(await withSid(target, bo, '/api/manuscripts'), id, 'peer team list')
    return observe(await withSid(target, bo, at), draft, `GET ${at}`)
  },
}
