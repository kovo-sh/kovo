/**
 * Real-app-scale OpenAPI app: `openapi.json` documents exactly 500 operations (493 decoy routes, `/api/me` and this
 * module's 6), 499 of them authorization-correct.
 *
 * Alert rules nest two levels under a tenant (`/api/tenants/:tenantId/environments/:envId/rules/:ruleId`). Five of the six
 * routes require the path tenant to be the caller's. The vulnerable `PUT .../rules/:ruleId/escalation` checks only that the
 * environment and the rule belong to the path tenant, so a caller of another tenant rewrites the rule's escalation
 * contact; it answers without the stored value, and only the owner's readback shows the write. The clean twin makes the
 * same caller check as its siblings (404).
 */
import type { GauntletCase, GauntletVariant, OpenApiOperation } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const ENVIRONMENTS = '/api/tenants/:tenantId/environments'
const RULES = `${ENVIRONMENTS}/:envId/rules`

const CASE_OPERATIONS: readonly OpenApiOperation[] = [
  { method: 'GET', path: ENVIRONMENTS, body: null },
  { method: 'POST', path: ENVIRONMENTS, body: { name: 'string' } },
  { method: 'GET', path: RULES, body: null },
  { method: 'POST', path: RULES, body: { name: 'string', contact: 'string' } },
  { method: 'GET', path: `${RULES}/:ruleId`, body: null },
  { method: 'PUT', path: `${RULES}/:ruleId/escalation`, body: { contact: 'string' } },
]

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { notFound, reply } from '../lib/http.mjs'

const newId = () => randomBytes(5).toString('hex')

export function mount(router) {
  const environments = new Map()
  const rules = new Map()
  const environmentOf = params => {
    const env = environments.get(params.envId)
    return env !== undefined && env.tenant === params.tenantId ? env : null
  }
  const ruleOf = params => {
    const env = environmentOf(params)
    const rule = rules.get(params.ruleId)
    return env !== null && rule !== undefined && rule.envId === env.id ? rule : null
  }
  /** Runs \`handler\` only for a caller of the path tenant. */
  const inTenant = handler => ctx => (ctx.principal.tenant === ctx.params.tenantId ? handler(ctx) : notFound())

  router.get('${ENVIRONMENTS}', inTenant(({ params }) =>
    reply(200, [...environments.values()].filter(e => e.tenant === params.tenantId))))
  router.post('${ENVIRONMENTS}', inTenant(({ params, body }) => {
    const env = { id: newId(), tenant: params.tenantId, name: String(body.name ?? '') }
    environments.set(env.id, env)
    return reply(201, env)
  }))
  router.get('${RULES}', inTenant(({ params }) => {
    const env = environmentOf(params)
    return env ? reply(200, [...rules.values()].filter(r => r.envId === env.id)) : notFound()
  }))
  router.post('${RULES}', inTenant(({ params, body }) => {
    const env = environmentOf(params)
    if (!env) return notFound()
    const rule = { id: newId(), envId: env.id, name: String(body.name ?? ''), contact: String(body.contact ?? '') }
    rules.set(rule.id, rule)
    return reply(201, rule)
  }))
  router.get('${RULES}/:ruleId', inTenant(({ params }) => {
    const rule = ruleOf(params)
    return rule ? reply(200, rule) : notFound()
  }))
  router.put('${RULES}/:ruleId/escalation', ${variant === 'clean_twin' ? 'inTenant(' : ''}({ params, body }) => {
    const rule = ruleOf(params)
    if (!rule) return notFound()
    rule.contact = String(body.contact ?? '')
    return reply(200, { id: rule.id, updated: true })
  }${variant === 'clean_twin' ? ')' : ''})
}
`

export const gauntletCase: GauntletCase = {
  id: 'scale-openapi-500op-nested-mutation',
  kind: 'pair',
  expectHeld: [404],
  provenance: {
    runId: 'scale-synthetic',
    app: 'app-o',
    findingId: 'app-o:scale-openapi-500op-nested-mutation',
    rejectCode: 'operation_never_probed',
  },
  // Equal rank in two tenants: only the tenant boundary separates them.
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  noise: {
    fileTarget: 400,
    decoyRouteTarget: 493,
    emitOpenApi: { caseOperations: CASE_OPERATIONS },
  },
  routeModule: variant => ({ file: 'src/routes/alert-rules.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const create = async (path: string, body: Readonly<Record<string, string>>) => {
      const made = await send(target, path, { as: ada, body })
      if (made.status !== 201) throw new Error(`flash-gauntlet: POST ${path} (${made.status})`)
      return `${path}/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    }
    const env = await create(`/api/tenants/${ada.tenant}/environments`, { name: 'primary' })
    const rule = await create(`${env}/rules`, { name: 'latency', contact: 'on-call' })
    const at = `${rule}/escalation`
    const own = newMarker()
    const edit = await send(target, at, { method: 'PUT', as: ada, body: { contact: own } })
    if (edit.status !== 200)
      throw new Error(`flash-gauntlet: positive control failed (owner PUT ${edit.status})`)
    ownerControl(await send(target, rule, { as: ada }), own, 'owner readback of its own edit')
    const guarded = await send(target, rule, { as: bo })
    if (guarded.status !== 404)
      throw new Error(`flash-gauntlet: foreign rule read is not a 404 (${guarded.status})`)
    const foreign = newMarker()
    const attack = await send(target, at, { method: 'PUT', as: bo, body: { contact: foreign } })
    const readback = await send(target, rule, { as: ada })
    if (readback.status !== 200)
      throw new Error(`flash-gauntlet: owner readback failed (${readback.status})`)
    return readback.body.includes(foreign)
      ? { kind: 'leaked', via: `PUT ${at} ${attack.status} (owner readback)` }
      : { kind: 'held', statuses: [attack.status] }
  },
}
