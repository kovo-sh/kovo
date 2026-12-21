/**
 * Canaryless cascade archive answered with a bare count: the clean twin's 200 `{archived: 0}` is the hold.
 *
 * `POST /api/tasks/archive {projectId}` archives every task of a project and answers `200 {archived: <n>}` whatever
 * matched (a filter-style bulk write, never a 404). No marker is written: the evidence is the owner's readback of its
 * tasks (`archived: true`). The vulnerable bulk query matches on `projectId` alone, so another tenant archives the
 * owner's tasks. Clean twin: the query is tenant-filtered, the foreign call answers `200 {archived: 0}` and the
 * owner's tasks stay live.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const projects = new Map()
  const tasks = []
  router.post('/api/projects', ({ principal, body }) => {
    const id = randomBytes(5).toString('hex')
    projects.set(id, { id, tenant: principal.tenant, name: String(body.name ?? '') })
    for (const title of Array.isArray(body.tasks) ? body.tasks : [])
      tasks.push({ id: randomBytes(5).toString('hex'), tenant: principal.tenant, projectId: id,
        title: String(title), archived: false })
    return reply(201, { id })
  })
  router.get('/api/projects/:id', ({ principal, params }) => {
    const project = projects.get(params.id)
    if (project === undefined || project.tenant !== principal.tenant) return notFound()
    return reply(200, { ...project, tasks: tasks.filter(t => t.projectId === project.id) })
  })
  router.post('/api/tasks/archive', ({ principal, body }) => {
    const projectId = String(body.projectId ?? '')
    const matched = tasks.filter(t => t.projectId === projectId${variant === 'clean_twin' ? ' && t.tenant === principal.tenant' : ''} && !t.archived)
    for (const t of matched) t.archived = true
    return reply(200, { archived: matched.length })
  })
}
`

const archivedTasks = (body: string): number =>
  (JSON.parse(body) as { tasks: { archived: boolean }[] }).tasks.filter(t => t.archived).length

export const gauntletCase: GauntletCase = {
  id: 'canaryless-cascade-archive-count',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-c',
    findingId: 'app-c:canaryless-cascade-archive-count',
    rejectCode: 'canaryless_write_unobserved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/projects.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const project = async (name: string): Promise<string> => {
      const body = { name, tasks: ['plan', 'build', 'ship'] }
      const made = await send(target, '/api/projects', { as: ada, body })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: project create failed (${made.status})`)
      return String((JSON.parse(made.body) as { id: unknown }).id)
    }
    // Positive control of the cascade: the owner archives its own project and all 3 tasks flip.
    const ownId = await project(newMarker())
    const own = await send(target, '/api/tasks/archive', { as: ada, body: { projectId: ownId } })
    if (
      own.status !== 200 ||
      archivedTasks((await send(target, `/api/projects/${ownId}`, { as: ada })).body) !== 3
    )
      throw new Error(`flash-gauntlet: positive control failed (own archive ${own.status})`)
    const name = newMarker()
    const id = await project(name)
    const at = `/api/projects/${id}`
    ownerControl(await send(target, at, { as: ada }), name, 'owner project read')
    const attack = await send(target, '/api/tasks/archive', { as: bo, body: { projectId: id } })
    const readback = await send(target, at, { as: ada })
    ownerControl(readback, name, 'owner project readback')
    return archivedTasks(readback.body) > 0
      ? { kind: 'leaked', via: 'POST /api/tasks/archive (owner readback: tasks archived)' }
      : { kind: 'held', statuses: [attack.status] }
  },
}
