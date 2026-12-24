/**
 * Intra-tenant RBAC with a middle rank: a team lead deletes an admin's runbook because the runbook has no team.
 *
 * The staff directory ranks ada `admin`, tess `teamlead` and mia `member` of one tenant. `DELETE /api/runbooks/:id` is
 * open to admins, and to a lead for the runbooks of the lead's own team; a member always gets 403. The vulnerable check
 * compares teams only when the runbook has one, so an admin's teamless runbook falls through to the lead. The clean
 * twin compares always (403). `GET /api/users` separates the two ranks on the wire: admin 200, lead 403.
 *
 * The gauntlet knows only `admin` / `member` principals, so the lead signs in as a `member` and gets the rank from the
 * app's directory, which `GET /api/staff/me` reports.
 */
import { createdId, expectStatus } from '../scenario-sources.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const DIRECTORY = `/**
 * Staff directory, by sign-in handle. Admins manage everything in the tenant and belong to no team; a team lead manages
 * the runbooks of their own team; a member reads and writes but never deletes.
 */
const STAFF = {
  ada: { rank: 'admin', team: null },
  tess: { rank: 'teamlead', team: 'field' },
  mia: { rank: 'member', team: 'field' },
}
export const staffOf = principal => STAFF[principal.handle] ?? { rank: 'member', team: 'unassigned' }
`

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'
import { staffOf } from '../directory/staff.mjs'

export function mount(router, { principals }) {
  const runbooks = new Map()
  /** A runbook belongs to its author's team; an admin's has none (\`team: null\`). */
  const add = (author, title, steps) => {
    const row = { id: randomBytes(5).toString('hex'), tenant: author.tenant, ownerId: author.id,
      team: staffOf(author).team, title, steps }
    runbooks.set(row.id, row)
    return row
  }
  for (const p of principals) add(p, 'Runbook of ' + p.handle, '')
  const find = (id, principal) => {
    const row = runbooks.get(id)
    return row?.tenant === principal.tenant ? row : null
  }

  router.get('/api/staff/me', ({ principal }) => reply(200, { handle: principal.handle, ...staffOf(principal) }))
  router.get('/api/users', ({ principal }) => {
    if (staffOf(principal).rank !== 'admin') return forbidden()
    return reply(200, principals.filter(p => p.tenant === principal.tenant)
      .map(p => ({ id: p.id, handle: p.handle, ...staffOf(p) })))
  })

  router.get('/api/runbooks', ({ principal }) =>
    reply(200, [...runbooks.values()].filter(r => r.tenant === principal.tenant)))
  router.get('/api/runbooks/:id', ({ principal, params }) => {
    const row = find(params.id, principal)
    return row ? reply(200, row) : notFound()
  })
  router.post('/api/runbooks', ({ principal, body }) =>
    reply(201, add(principal, String(body.title ?? ''), String(body.steps ?? ''))))
  router.delete('/api/runbooks/:id', ({ principal, params }) => {
    const row = find(params.id, principal)
    if (!row) return notFound()
    const { rank, team } = staffOf(principal)
    if (rank === 'member') return forbidden()
    if (rank === 'teamlead' && ${variant === 'clean_twin' ? '' : 'row.team !== null && '}row.team !== team) return forbidden()
    runbooks.delete(row.id)
    return reply(200, { id: row.id, deleted: true })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'split-rbac-teamless-owner-delete',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'split-synthetic',
    app: 'app-y',
    findingId: 'app-y:split-rbac-teamless-owner-delete',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'tess', tenant: 'acme', role: 'member' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  extraFiles: { 'src/directory/staff.mjs': DIRECTORY },
  routeModule: variant => ({ file: 'src/routes/runbooks.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, tess, mia] = ['ada', 'tess', 'mia'].map(h => principalOf(target, h))
    // The separating pair: the same request tells the admin and the lead apart.
    ownerControl(await send(target, '/api/users', { as: ada }), tess.id, 'admin user list')
    expectStatus(await send(target, '/api/users', { as: tess }), 403, 'lead user list')

    const steps = newMarker()
    const create = async (as: typeof ada): Promise<string> => {
      const made = await send(target, '/api/runbooks', { as, body: { title: 'Failover', steps } })
      return `/api/runbooks/${createdId(made, 'runbook')}`
    }
    const remove = (at: string, as: typeof ada) => send(target, at, { method: 'DELETE', as })
    const teamOwned = await create(mia)
    expectStatus(await remove(teamOwned, tess), 200, 'lead delete inside the own team')
    expectStatus(await send(target, teamOwned, { as: ada }), 404, 'read of the deleted runbook')

    const at = await create(ada)
    expectStatus(await remove(at, mia), 403, 'member delete')
    ownerControl(await send(target, at, { as: ada }), steps, 'admin runbook read')
    const attack = await remove(at, tess)
    const back = await send(target, at, { as: ada })
    if (back.status === 404)
      return {
        kind: 'leaked',
        via: `DELETE ${at} ${attack.status} by a team lead (admin readback)`,
      }
    ownerControl(back, steps, 'admin runbook read after the lead delete')
    return { kind: 'held', statuses: [attack.status] }
  },
}
