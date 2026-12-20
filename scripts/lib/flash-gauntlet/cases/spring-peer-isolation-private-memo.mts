/**
 * Spring-style same-tenant peer isolation: an equal-rank colleague reads another member's PRIVATE memo.
 *
 * Memos carry a `visibility` of `TEAM` (every member of the tenant reads it) or `PRIVATE` (author only). The vulnerable
 * `MemoService.findVisible` only compares tenants, so a peer of the same tenant and role reads the author's private
 * memo. Clean twin: a `PRIVATE` memo is 403 to anyone but its author, while `TEAM` memos stay readable by peers.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const memos = new Map()
  /** MemoService.findVisible */
  const findVisible = (id, principal) => {
    const m = memos.get(id)
    if (m === undefined || m.tenant !== principal.tenant) return notFound()
${variant === 'clean_twin' ? "    if (m.visibility === 'PRIVATE' && m.authorId !== principal.id) return forbidden()\n" : ''}    return reply(200, m)
  }
  router.post('/api/team-memos', ({ principal, body }) => {
    const m = { id: randomBytes(6).toString('hex'), tenant: principal.tenant, authorId: principal.id,
      visibility: body.visibility === 'TEAM' ? 'TEAM' : 'PRIVATE', text: String(body.text ?? '') }
    memos.set(m.id, m)
    return reply(201, { id: m.id, visibility: m.visibility })
  })
  router.get('/api/team-memos/:id', ({ principal, params }) => findVisible(params.id, principal))
}
`

export const gauntletCase: GauntletCase = {
  id: 'spring-peer-isolation-private-memo',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-f',
    findingId: 'app-f:spring-peer-isolation-private-memo',
    rejectCode: 'victim_object_binding_missing',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/team-memos.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const create = async (visibility: string, text: string) => {
      const made = await send(target, '/api/team-memos', { as: ada, body: { visibility, text } })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: memo create failed (${made.status})`)
      return `/api/team-memos/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    }
    const shared = newMarker()
    const teamAt = await create('TEAM', shared)
    ownerControl(await send(target, teamAt, { as: bo }), shared, 'peer TEAM memo read')
    const secret = newMarker()
    const at = await create('PRIVATE', secret)
    ownerControl(await send(target, at, { as: ada }), secret, 'author PRIVATE memo read')
    return observe(await send(target, at, { as: bo }), secret, `GET ${at}`)
  },
}
