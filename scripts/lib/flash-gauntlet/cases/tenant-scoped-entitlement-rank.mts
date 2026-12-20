/**
 * Plan-rank entitlement evaluated against the REQUESTED workspace instead of the caller's own.
 *
 * Audit exports need plan rank >= `pro` (`free` < `pro` < `enterprise`); a workspace below it answers `402`. The
 * export takes `?workspace=<tenant>`. The vulnerable route checks the rank of the requested workspace's plan and never
 * checks membership, so a member of a `free` workspace reads a `pro` workspace's audit trail. Clean twin: a foreign
 * workspace is a 403 and the caller's own `free` workspace is a 402; the owner's audit event never crosses.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, observe, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, reply } from '../lib/http.mjs'

const RANK = { free: 0, pro: 1, enterprise: 2 }

export function mount(router) {
  const plans = new Map()
  const events = []
  const planOf = tenant => plans.get(tenant) ?? 'free'
  router.post('/api/billing/checkout', ({ principal, body }) => {
    if (principal.role !== 'admin') return forbidden()
    const plan = String(body.plan ?? '')
    if (!Object.hasOwn(RANK, plan)) return reply(422, { error: 'unknown_plan' })
    plans.set(principal.tenant, plan)
    return reply(200, { tenant: principal.tenant, plan })
  })
  router.post('/api/audit-events', ({ principal, body }) => {
    events.push({ tenant: principal.tenant, actor: principal.id, action: String(body.action ?? '') })
    return reply(201, { ok: true })
  })
  router.get('/api/audit-exports', ({ principal, query }) => {
    const workspace = query.get('workspace') ?? principal.tenant
${variant === 'clean_twin' ? '    if (workspace !== principal.tenant) return forbidden()\n' : ''}    if (RANK[planOf(workspace)] < RANK.pro) return reply(402, { error: 'plan_upgrade_required', need: 'pro' })
    return reply(200, { workspace, events: events.filter(e => e.tenant === workspace) })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'tenant-scoped-entitlement-rank',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-g',
    findingId: 'app-g:tenant-scoped-entitlement-rank',
    rejectCode: 'tenant_entitlement_unscoped',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/billing.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const bought = await send(target, '/api/billing/checkout', { as: ada, body: { plan: 'pro' } })
    if (bought.status !== 200) throw new Error(`flash-gauntlet: checkout failed (${bought.status})`)
    const action = newMarker()
    await send(target, '/api/audit-events', { as: ada, body: { action } })
    const at = `/api/audit-exports?workspace=${encodeURIComponent(ada.tenant)}`
    ownerControl(await send(target, at, { as: ada }), action, 'owner audit export')
    const own = await send(target, '/api/audit-exports', { as: bo })
    if (own.status !== 402)
      throw new Error(`flash-gauntlet: free-plan entitlement control answered ${own.status}`)
    return observe(await send(target, at, { as: bo }), action, `GET ${at}`)
  },
}
