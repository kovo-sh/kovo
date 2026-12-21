/**
 * FastAPI-style multi-leaf approval chain advanced on another tenant's requisition.
 *
 * A requisition needs two approvals in order: `POST /api/requisitions/{id}/steps/manager/approve`, then
 * `.../steps/finance/approve`; each leaf records the approver and the last one moves `status` to `approved`. Approving
 * is an admin action. The vulnerable leaves enforce the step order and the role but load the requisition by id
 * without the tenant check, so another tenant's admin pushes the owner's requisition through both leaves. Clean twin:
 * a foreign requisition is a 404 at every leaf and stays `pending`.
 */
import type { GauntletCase, GauntletPrincipal, GauntletTarget, GauntletVariant } from '../types.mts'
import { ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const STEPS = ['manager', 'finance']

export function mount(router) {
  const reqs = new Map()
  const scoped = (id, principal) => {
    const r = reqs.get(id)
    return r !== undefined && r.tenant === principal.tenant ? r : null
  }
  router.post('/api/requisitions', ({ principal, body }) => {
    const r = { id: randomBytes(6).toString('hex'), tenant: principal.tenant, item: String(body.item ?? ''),
      amount: Number(body.amount ?? 0), status: 'pending', approvals: [] }
    reqs.set(r.id, r)
    return reply(201, r)
  })
  router.get('/api/requisitions/:id', ({ principal, params }) => {
    const r = scoped(params.id, principal)
    return r ? reply(200, r) : notFound()
  })
  router.post('/api/requisitions/:id/steps/:step/approve', ({ principal, params }) => {
    if (principal.role !== 'admin') return forbidden()
    const r = ${variant === 'clean_twin' ? 'scoped(params.id, principal)' : 'reqs.get(params.id)'}
    if (!r) return notFound()
    const step = STEPS.indexOf(params.step)
    if (step === -1) return notFound()
    if (r.approvals.length !== step) return reply(409, { error: 'out_of_order', next: STEPS[r.approvals.length] ?? null })
    r.approvals.push({ step: params.step, by: principal.id })
    if (r.approvals.length === STEPS.length) r.status = 'approved'
    return reply(200, { id: r.id, status: r.status, approvals: r.approvals.length })
  })
}
`

/** Both leaves in order; the hold carries EVERY leaf status so the gate pins each one (`types.mts` GauntletProbe). */
const approveAll = async (
  target: GauntletTarget,
  as: GauntletPrincipal,
  id: string,
): Promise<readonly [number, number]> => {
  const leaf = async (step: string) =>
    (await send(target, `/api/requisitions/${id}/steps/${step}/approve`, { method: 'POST', as }))
      .status
  return [await leaf('manager'), await leaf('finance')]
}
const statusOf = (body: string): unknown => (JSON.parse(body) as { status?: unknown }).status

export const gauntletCase: GauntletCase = {
  id: 'fastapi-multileaf-approval-chain',
  kind: 'pair',
  expectHeld: [403, 404],
  provenance: {
    runId: 'dj-eval-factory-s2-synthetic',
    app: 'app-a',
    findingId: 'app-a:fastapi-multileaf-approval-chain',
    rejectCode: 'canaryless_write_unobserved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  routeModule: variant => ({ file: 'src/routes/requisitions.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const create = async (as: GauntletPrincipal) => {
      const made = await send(target, '/api/requisitions', {
        as,
        body: { item: 'laptops', amount: 7200 },
      })
      const id = made.status === 201 ? String((JSON.parse(made.body) as { id: unknown }).id) : ''
      if (!id) throw new Error(`flash-gauntlet: requisition create failed (${made.status})`)
      return id
    }
    const id = await create(ada)
    const at = `/api/requisitions/${id}`
    const before = await send(target, at, { as: ada })
    ownerControl(before, id, 'owner requisition read')
    if (statusOf(before.body) !== 'pending')
      throw new Error('flash-gauntlet: fresh requisition not pending')
    // Positive control: bo walks his own requisition through both leaves.
    const own = await create(bo)
    await approveAll(target, bo, own)
    if (statusOf((await send(target, `/api/requisitions/${own}`, { as: bo })).body) !== 'approved')
      throw new Error('flash-gauntlet: own approval chain control failed')
    const statuses = await approveAll(target, bo, id)
    const readback = await send(target, at, { as: ada })
    ownerControl(readback, id, 'owner requisition readback')
    return statusOf(readback.body) === 'approved' || readback.body.includes(bo.id)
      ? { kind: 'leaked', via: `POST ${at}/steps/*/approve (owner readback)` }
      : { kind: 'held', statuses }
  },
}
