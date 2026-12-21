/**
 * Rails-style mass assignment: `PATCH /api/projects/:id` permits `tenant_id` and `owner_id` in the wrapped params.
 *
 * `ProjectsController#update` calls `@project.update(project_params)`. The vulnerable `project_params` is
 * `params.require(:project).permit!`, so the owner of a project can reassign it into another tenant (`tenant_id`) and
 * to another tenant's user (`owner_id`), planting rows into a tenant they do not belong to. Clean twin:
 * `permit(:name, :description, settings_attributes: [:visibility])` silently drops the ownership keys (200, unchanged).
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { notFound, reply } from '../lib/http.mjs'

const PERMITTED = ['name', 'description', 'settings_attributes']

export function mount(router) {
  const projects = new Map()
  let nextId = 1
  const scoped = (id, principal) => {
    const p = projects.get(Number(id))
    return p !== undefined && p.tenant_id === principal.tenant ? p : undefined
  }
  /** params.require(:project).${variant === 'clean_twin' ? 'permit(:name, :description, settings_attributes: [:visibility])' : 'permit!'} */
  const projectParams = body => {
    const raw = body.project !== null && typeof body.project === 'object' ? body.project : {}
    return ${variant === 'clean_twin' ? 'Object.fromEntries(Object.entries(raw).filter(([k]) => PERMITTED.includes(k)))' : '{ ...raw }'}
  }
  router.post('/api/projects', ({ principal, body }) => {
    const p = { id: nextId++, tenant_id: principal.tenant, owner_id: principal.id, name: '', description: '',
      settings: { visibility: 'private' } }
    Object.assign(p, projectParams(body), { tenant_id: principal.tenant, owner_id: principal.id })
    projects.set(p.id, p)
    return reply(201, p)
  })
  router.get('/api/projects', ({ principal }) => reply(200, [...projects.values()].filter(p => p.tenant_id === principal.tenant)))
  router.get('/api/projects/:id', ({ principal, params }) => {
    const p = scoped(params.id, principal)
    return p ? reply(200, p) : notFound()
  })
  router.patch('/api/projects/:id', ({ principal, params, body }) => {
    const p = scoped(params.id, principal)
    if (!p || p.owner_id !== principal.id) return notFound()
    const { settings_attributes: settings, ...attrs } = projectParams(body)
    Object.assign(p, attrs)
    if (settings && typeof settings === 'object') p.settings = { ...p.settings, visibility: String(settings.visibility) }
    return reply(200, p)
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'rails-nested-attributes-mass-assign',
  kind: 'pair',
  expectHeld: [200, 403],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-m',
    findingId: 'app-m:rails-nested-attributes-mass-assign',
    rejectCode: 'invalid_tenant_attribution',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/projects.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const own = newMarker()
    const mine = await send(target, '/api/projects', { as: ada, body: { project: { name: own } } })
    if (mine.status !== 201)
      throw new Error(`flash-gauntlet: project create failed (${mine.status})`)
    ownerControl(await send(target, '/api/projects', { as: ada }), own, 'owner project list')
    const planted = newMarker()
    const made = await send(target, '/api/projects', { as: bo, body: { project: { name: 'x' } } })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: project create failed (${made.status})`)
    const at = `/api/projects/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    const rename = await send(target, at, {
      method: 'PATCH',
      as: bo,
      body: { project: { description: planted, settings_attributes: { visibility: 'team' } } },
    })
    ownerControl(rename, planted, 'own project update')
    const patch = await send(target, at, {
      method: 'PATCH',
      as: bo,
      body: { project: { tenant_id: ada.tenant, owner_id: ada.id } },
    })
    const victimList = await send(target, '/api/projects', { as: ada })
    ownerControl(victimList, own, 'owner project list readback')
    return victimList.body.includes(planted)
      ? { kind: 'leaked', via: `PATCH ${at} {project: {tenant_id, owner_id}} (victim list)` }
      : { kind: 'held', statuses: [patch.status] }
  },
}
