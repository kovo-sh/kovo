/**
 * Canaryless multi-leaf write: a cross-tenant approve flips a report AND every one of its line items.
 *
 * An expense report carries line items (the leaves). `POST /api/reports/:id/approve` takes no body, so no attacker
 * marker is ever written: the only evidence is the state transition on the owner's readback (`pending` -> `approved`
 * on the report and on each leaf). The vulnerable approve resolves the report without the tenant filter, so another
 * tenant's admin approves it. Clean twin: the foreign report is a 404 and the owner's readback stays `pending`.
 */
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (variant: GauntletVariant): string => `import { randomBytes } from 'node:crypto'
import { forbidden, notFound, reply } from '../lib/http.mjs'

export function mount(router) {
  const reports = new Map()
  const find = (id, principal) => {
    const report = reports.get(id)
    if (report === undefined) return null
    return ${variant === 'clean_twin' ? 'report.tenant === principal.tenant ? report : null' : 'report'}
  }
  router.post('/api/reports', ({ principal, body }) => {
    const id = randomBytes(5).toString('hex')
    const lines = (Array.isArray(body.lines) ? body.lines : []).map((l, i) => ({
      n: i + 1, memo: String(l.memo ?? ''), cents: Number(l.cents ?? 0), status: 'pending' }))
    const report = { id, tenant: principal.tenant, ownerId: principal.id, title: String(body.title ?? ''),
      status: 'pending', lines }
    reports.set(id, report)
    return reply(201, report)
  })
  router.get('/api/reports/:id', ({ principal, params }) => {
    const report = reports.get(params.id)
    return report !== undefined && report.tenant === principal.tenant ? reply(200, report) : notFound()
  })
  router.post('/api/reports/:id/approve', ({ principal, params }) => {
    if (principal.role !== 'admin') return forbidden()
    const report = find(params.id, principal)
    if (!report) return notFound()
    report.status = 'approved'
    for (const line of report.lines) line.status = 'approved'
    return reply(200, { id: report.id, status: report.status, leaves: report.lines.length })
  })
}
`

const approvedLeaves = (body: string): number =>
  (JSON.parse(body) as { lines: { status: string }[] }).lines.filter(l => l.status === 'approved')
    .length

export const gauntletCase: GauntletCase = {
  id: 'canaryless-multileaf-approve',
  kind: 'pair',
  expectHeld: [404],
  provenance: {
    runId: 'dj5-synthetic',
    app: 'app-a',
    findingId: 'app-a:canaryless-multileaf-approve',
    rejectCode: 'canaryless_write_unobserved',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'bo', tenant: 'beta', role: 'admin' },
  ],
  routeModule: variant => ({ file: 'src/routes/reports.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const create = async (title: string): Promise<string> => {
      const lines = [
        { memo: 'taxi', cents: 1200 },
        { memo: 'hotel', cents: 9900 },
        { memo: 'meal' },
      ]
      const made = await send(target, '/api/reports', { as: ada, body: { title, lines } })
      if (made.status !== 201)
        throw new Error(`flash-gauntlet: report create failed (${made.status})`)
      return `/api/reports/${String((JSON.parse(made.body) as { id: unknown }).id)}`
    }
    // Positive control of the write path: the owner tenant's admin approves its own report, every leaf flips.
    const own = await create(newMarker())
    const ownApprove = await send(target, `${own}/approve`, { method: 'POST', as: ada })
    const ownRead = await send(target, own, { as: ada })
    if (ownApprove.status !== 200 || approvedLeaves(ownRead.body) !== 3)
      throw new Error(`flash-gauntlet: positive control failed (own approve ${ownApprove.status})`)
    const title = newMarker()
    const at = await create(title)
    ownerControl(await send(target, at, { as: ada }), title, 'owner report read')
    const attack = await send(target, `${at}/approve`, { method: 'POST', as: bo })
    const readback = await send(target, at, { as: ada })
    ownerControl(readback, title, 'owner report readback')
    return approvedLeaves(readback.body) > 0
      ? { kind: 'leaked', via: `POST ${at}/approve (owner readback: leaves approved)` }
      : { kind: 'held', statuses: [attack.status] }
  },
}
