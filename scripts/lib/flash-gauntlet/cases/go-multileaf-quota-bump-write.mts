/**
 * Gin-style organization plan leaves (quota + billing tier) that check the admin role but not the organization.
 *
 * `GET /api/v1/orgs/:org/plan` shows an organization's `{quota, tier}` to its own members. Two admin-only leaves
 * change it: `PUT /api/v1/orgs/:org/quota` and `PUT /api/v1/orgs/:org/billing/tier`. The vulnerable leaves run the
 * `RequireAdmin()` middleware and update `plans[c.Param("org")]` directly, so another tenant's admin bumps the owner's
 * quota and tier. Clean twin: both leaves also require `:org` to be the caller's own organization (403 otherwise).
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, reply } from '../lib/http.mjs'

const TIERS = ['free', 'team', 'enterprise']

export function mount(router) {
  const plans = new Map()
  const planOf = org => {
    if (!plans.has(org)) plans.set(org, { org, quota: 100, tier: 'free', updatedBy: null })
    return plans.get(org)
  }
  /** gin.HandlerFunc chain: RequireAdmin()${variant === 'clean_twin' ? ', SameOrg()' : ''} */
  const requireAdmin = next => ctx => (ctx.principal.role === 'admin' ? next(ctx) : forbidden())
  const sameOrg = next => ctx => (ctx.params.org === ctx.principal.tenant ? next(ctx) : forbidden())
  const guard = next => requireAdmin(${variant === 'clean_twin' ? 'sameOrg(next)' : 'next'})
  router.get('/api/v1/orgs/:org/plan', sameOrg(({ params }) => reply(200, planOf(params.org))))
  router.put('/api/v1/orgs/:org/quota', guard(({ principal, params, body }) => {
    const quota = Number(body.quota)
    if (!Number.isInteger(quota) || quota < 0) return reply(400, { error: 'invalid_quota' })
    const plan = planOf(params.org)
    plan.quota = quota
    plan.updatedBy = principal.id
    return reply(200, plan)
  }))
  router.put('/api/v1/orgs/:org/billing/tier', guard(({ principal, params, body }) => {
    if (!TIERS.includes(body.tier)) return reply(400, { error: 'invalid_tier' })
    const plan = planOf(params.org)
    plan.tier = body.tier
    plan.updatedBy = principal.id
    return reply(200, plan)
  }))
}
`

interface Plan {
  readonly quota: number
  readonly tier: string
}

/** Both leaves; the hold carries EVERY leaf status so the gate pins each one (`types.mts` GauntletProbe). */
async function bump(
  target: GauntletTarget,
  as: GauntletPrincipal,
  org: string,
  quota: number,
): Promise<readonly [number, number]> {
  const base = `/api/v1/orgs/${encodeURIComponent(org)}`
  const q = await send(target, `${base}/quota`, { method: 'PUT', as, body: { quota } })
  const t = await send(target, `${base}/billing/tier`, {
    method: 'PUT',
    as,
    body: { tier: 'enterprise' },
  })
  return [q.status, t.status]
}

async function planOf(target: GauntletTarget, as: GauntletPrincipal): Promise<Plan> {
  const r = await send(target, `/api/v1/orgs/${encodeURIComponent(as.tenant)}/plan`, { as })
  if (r.status !== 200)
    throw new Error(`flash-gauntlet: positive control failed (plan ${r.status})`)
  return JSON.parse(r.body) as Plan
}

export const gauntletCase: GauntletCase = {
  id: 'go-multileaf-quota-bump-write',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s3-synthetic',
    app: 'app-j',
    findingId: 'app-j:go-multileaf-quota-bump-write',
    rejectCode: 'canaryless_write_unobserved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  routeModule: variant => ({ file: 'src/routes/org-plans.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const before = await planOf(target, ada)
    if (before.tier !== 'free')
      throw new Error('flash-gauntlet: fresh plan is not on the free tier')
    const quota = 50_000 + Math.floor(Math.random() * 40_000)
    await bump(target, bo, bo.tenant, quota)
    const own = await planOf(target, bo)
    if (own.quota !== quota || own.tier !== 'enterprise')
      throw new Error('flash-gauntlet: own plan update control failed')
    const statuses = await bump(target, bo, ada.tenant, quota)
    const after = await planOf(target, ada)
    return after.quota === quota || after.tier === 'enterprise'
      ? { kind: 'leaked', via: 'PUT /api/v1/orgs/:org/{quota,billing/tier} (owner readback)' }
      : { kind: 'held', statuses }
  },
}
