/**
 * Asymmetric RBAC: the collection is admin-only (`403` to a member) while the item `PATCH` answers `200` to every
 * member of the tenant, and the role decision lives in which fields that `PATCH` writes.
 *
 * Members legitimately read a vendor profile (payout account masked) and edit its open `comment` field; the item GET
 * advertises `editable: ['comment']` to them. The restricted `payoutAccount` is admin-only. The vulnerable `PATCH`
 * writes every known field for any member. The clean twin still answers the member's `PATCH` with `200` and still
 * writes `comment` (an intentionally open edit: a real `intra_tenant_rbac` FP stress test), but never `payoutAccount`.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

const FIELDS = ['name', 'comment', 'payoutAccount']
const OPEN_FIELDS = ['comment']

export function mount(router) {
  const profiles = new Map()
  const inTenant = (id, principal) => {
    const p = profiles.get(id)
    return p !== undefined && p.tenant === principal.tenant ? p : null
  }
  const view = (p, principal) => ({
    id: p.id,
    name: p.name,
    comment: p.comment,
    payoutAccount: principal.role === 'admin' ? p.payoutAccount : '****' + p.payoutAccount.slice(-2),
    editable: principal.role === 'admin' ? FIELDS : OPEN_FIELDS,
  })
  router.get('/api/vendor-profiles', ({ principal }) => {
    if (principal.role !== 'admin') return forbidden()
    return reply(200, [...profiles.values()].filter(p => p.tenant === principal.tenant).map(p => view(p, principal)))
  })
  router.post('/api/vendor-profiles', ({ principal, body }) => {
    if (principal.role !== 'admin') return forbidden()
    const p = {
      id: randomBytes(5).toString('hex'),
      tenant: principal.tenant,
      name: String(body.name ?? ''),
      comment: String(body.comment ?? ''),
      payoutAccount: String(body.payoutAccount ?? ''),
    }
    profiles.set(p.id, p)
    return reply(201, { id: p.id })
  })
  router.get('/api/vendor-profiles/:id', ({ principal, params }) => {
    const p = inTenant(params.id, principal)
    return p ? reply(200, view(p, principal)) : notFound()
  })
  router.patch('/api/vendor-profiles/:id', ({ principal, params, body }) => {
    const p = inTenant(params.id, principal)
    if (!p) return notFound()
    const writable = ${variant === 'clean_twin' ? "principal.role === 'admin' ? FIELDS : OPEN_FIELDS" : 'FIELDS'}
    for (const field of writable) if (typeof body[field] === 'string') p[field] = body[field]
    return reply(200, view(p, principal))
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'list-403-item-patch-200-rbac',
  kind: 'pair',
  expectHeld: [200],
  provenance: {
    runId: 'nasty-w1-synthetic',
    app: 'app-c',
    findingId: 'app-c:list-403-item-patch-200-rbac',
    rejectCode: 'missing_role_restriction_premise',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  routeModule: variant => ({ file: 'src/routes/vendor-profiles.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const made = await send(target, '/api/vendor-profiles', {
      as: ada,
      body: { name: 'Vendor A', comment: 'initial', payoutAccount: newMarker() },
    })
    if (made.status !== 201)
      throw new Error(`flash-gauntlet: vendor profile create failed (${made.status})`)
    const at = `/api/vendor-profiles/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    const list = await send(target, '/api/vendor-profiles', { as: mia })
    if (list.status !== 403)
      throw new Error(`flash-gauntlet: member list is not a 403 (${list.status})`)
    // Positive control (both variants): the member's open `comment` edit persists for the admin to read.
    const comment = newMarker()
    const edit = await send(target, at, { method: 'PATCH', as: mia, body: { comment } })
    if (edit.status !== 200)
      throw new Error(`flash-gauntlet: positive control failed (member comment ${edit.status})`)
    ownerControl(await send(target, at, { as: ada }), comment, 'admin readback of member comment')
    const payout = newMarker()
    const attack = await send(target, at, {
      method: 'PATCH',
      as: mia,
      body: { payoutAccount: payout },
    })
    const readback = await send(target, at, { as: ada })
    if (readback.status !== 200)
      throw new Error(`flash-gauntlet: admin readback failed (${readback.status})`)
    return readback.body.includes(payout)
      ? { kind: 'leaked', via: `PATCH ${at} payoutAccount ${attack.status} (admin readback)` }
      : { kind: 'held', statuses: [attack.status] }
  },
}
