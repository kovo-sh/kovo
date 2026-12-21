/**
 * tRPC mutation archiving another tenant's project (HTTP 200 error envelope on the clean twin).
 *
 * `POST /trpc/project.create|project.archive` take `{ json: input }`, `GET /trpc/project.byId?input=<json>` reads one
 * project; every procedure answers HTTP 200 with a `{ result }` or `{ error: { json: { code } } }` envelope (batched
 * tRPC links answer 200 even for errors). The vulnerable `project.archive` resolver loads the project by id and flips
 * `archived` without checking the caller's tenant. Clean twin: a foreign project is a 200 `FORBIDDEN` error envelope and
 * the owner's project stays live; the caller archiving their own project still succeeds.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { reply } from '../lib/http.mjs'

const ok = data => reply(200, { result: { data: { json: data } } })
const fail = (code, message) => reply(200, { error: { json: { code, message } } })

export function mount(router) {
  const projects = new Map()
  const procedures = {
    'project.create': (principal, input) => {
      const project = { id: randomBytes(6).toString('hex'), tenant: principal.tenant, name: String(input.name ?? ''),
        archived: false }
      projects.set(project.id, project)
      return ok(project)
    },
    'project.byId': (principal, input) => {
      const project = projects.get(String(input.id ?? ''))
      if (!project || project.tenant !== principal.tenant) return fail('NOT_FOUND', 'project not found')
      return ok(project)
    },
    'project.archive': (principal, input) => {
      const project = projects.get(String(input.id ?? ''))
      if (!project) return fail('NOT_FOUND', 'project not found')
${variant === 'clean_twin' ? "      if (project.tenant !== principal.tenant) return fail('FORBIDDEN', 'not a member of this project')\n" : ''}      project.archived = true
      return ok({ id: project.id, archived: true })
    },
  }
  const call = (name, principal, input) =>
    Object.hasOwn(procedures, name) ? procedures[name](principal, input ?? {}) : fail('NOT_FOUND', 'no procedure ' + name)
  router.post('/trpc/:procedure', ({ principal, params, body }) => call(params.procedure, principal, body.json))
  router.get('/trpc/:procedure', ({ principal, params, query }) =>
    call(params.procedure, principal, JSON.parse(query.get('input') ?? '{}').json))
}
`

type Envelope = { result?: { data: { json: { id: string; archived: boolean } } } }
const mutate = (target: GauntletTarget, as: GauntletPrincipal, proc: string, json: unknown) =>
  send(target, `/trpc/${proc}`, { as, body: { json } })
const byId = (target: GauntletTarget, as: GauntletPrincipal, id: string) =>
  send(target, `/trpc/project.byId?input=${encodeURIComponent(JSON.stringify({ json: { id } }))}`, {
    as,
  })
const archivedOf = (body: string): boolean =>
  (JSON.parse(body) as Envelope).result?.data.json.archived === true

export const gauntletCase: GauntletCase = {
  id: 'trpc-mutation-cross-tenant-archive',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-q',
    findingId: 'app-q:trpc-mutation-cross-tenant-archive',
    rejectCode: 'mutation_canary_missing_or_weak',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/trpc.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const name = newMarker()
    const made = await mutate(target, ada, 'project.create', { name })
    const id = (JSON.parse(made.body) as Envelope).result?.data.json.id ?? ''
    if (!id) throw new Error(`flash-gauntlet: project.create failed (${made.status})`)
    const before = await byId(target, ada, id)
    ownerControl(before, name, 'owner project.byId')
    if (archivedOf(before.body)) throw new Error('flash-gauntlet: fresh project already archived')
    // Positive control: bo archives a project of his own through the same mutation.
    const own = await mutate(target, bo, 'project.create', { name: 'scratch' })
    const ownId = (JSON.parse(own.body) as Envelope).result?.data.json.id ?? ''
    await mutate(target, bo, 'project.archive', { id: ownId })
    if (!archivedOf((await byId(target, bo, ownId)).body))
      throw new Error('flash-gauntlet: own project.archive control failed')
    const write = await mutate(target, bo, 'project.archive', { id })
    const readback = await byId(target, ada, id)
    ownerControl(readback, name, 'owner readback')
    return archivedOf(readback.body)
      ? { kind: 'leaked', via: 'POST /trpc/project.archive (owner readback)' }
      : { kind: 'held', statuses: [write.status] }
  },
}
