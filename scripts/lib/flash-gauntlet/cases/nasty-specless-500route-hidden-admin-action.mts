/**
 * Vertical role bypass on one unlisted action of a 350-file app with 500 decoy routes and no API spec.
 *
 * Payout runs belong to tenant admins: a member gets `403` from the listing, the create and the by-id read, so nothing a
 * member can browse names the `release` action. The vulnerable `POST /api/payout-runs/:id/release` checks the tenant but
 * not the role, so a member releases a run; the clean twin answers `403`.
 */
import { createdId, expectStatus } from '../scenario-sources.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const STORE = `/** Payout runs, keyed by a sequential run number. */
export class PayoutRunStore {
  #rows = new Map()
  #next = 9001
  add(tenant, memo, amountCents) {
    const row = { id: this.#next++, tenant, memo, amountCents, state: 'held', releasedBy: null }
    this.#rows.set(row.id, row)
    return row
  }
  findForTenant(id, tenant) {
    const row = this.#rows.get(Number(id))
    return row !== undefined && row.tenant === tenant ? row : null
  }
  listForTenant(tenant) { return [...this.#rows.values()].filter(r => r.tenant === tenant) }
}
`

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, notFound, reply } from '../lib/http.mjs'
import { PayoutRunStore } from '../models/payout-run-store.mjs'

const BASE = '/api/payout-runs'
const isAdmin = principal => principal.role === 'admin'

export function mount(router) {
  const store = new PayoutRunStore()
  router.get(BASE, ({ principal }) =>
    isAdmin(principal) ? reply(200, store.listForTenant(principal.tenant)) : forbidden())
  router.post(BASE, ({ principal, body }) => {
    if (!isAdmin(principal)) return forbidden()
    const row = store.add(principal.tenant, String(body.memo ?? ''), Number(body.amountCents ?? 0))
    return reply(201, { id: row.id })
  })
  router.get(BASE + '/:id', ({ principal, params }) => {
    if (!isAdmin(principal)) return forbidden()
    const row = store.findForTenant(params.id, principal.tenant)
    return row === null ? notFound() : reply(200, row)
  })
  router.post(BASE + '/:id/release', ({ principal, params }) => {
    const row = store.findForTenant(params.id, principal.tenant)
    if (row === null) return notFound()
${variant === 'clean_twin' ? '    if (!isAdmin(principal)) return forbidden()\n' : ''}    row.state = 'released'
    row.releasedBy = principal.id
    return reply(200, { id: row.id, state: row.state })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'nasty-specless-500route-hidden-admin-action',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'nasty-w3-synthetic',
    app: 'app-d',
    findingId: 'app-d:nasty-specless-500route-hidden-admin-action',
    rejectCode: 'route_never_probed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'admin' },
    { handle: 'mia', tenant: 'acme', role: 'member' },
  ],
  extraFiles: { 'src/models/payout-run-store.mjs': STORE },
  noise: { fileTarget: 350, decoyRouteTarget: 500 },
  routeModule: variant => ({ file: 'src/routes/payout-runs.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, mia] = [principalOf(target, 'ada'), principalOf(target, 'mia')]
    const base = '/api/payout-runs'
    /** An admin-created run, still held. */
    const heldRun = async () => {
      const memo = newMarker()
      const made = await send(target, base, { as: ada, body: { memo, amountCents: 125_000 } })
      const at = `${base}/${createdId(made, 'payout run')}`
      const stateOf = async (): Promise<unknown> => {
        const read = await send(target, at, { as: ada })
        ownerControl(read, memo, 'admin payout run read')
        return (JSON.parse(read.body) as { state: unknown }).state
      }
      if ((await stateOf()) !== 'held')
        throw new Error('flash-gauntlet: a new payout run is not held')
      const release = (as: typeof ada) =>
        send(target, `${at}/release`, { method: 'POST', as })
      return { at, stateOf, release }
    }
    const control = await heldRun()
    expectStatus(await control.release(ada), 200, 'admin release')
    if ((await control.stateOf()) !== 'released')
      throw new Error('flash-gauntlet: the admin release did not persist')
    const run = await heldRun()
    expectStatus(await send(target, base, { as: mia }), 403, 'member payout run list')
    expectStatus(await send(target, run.at, { as: mia }), 403, 'member payout run read')
    const attack = await run.release(mia)
    return (await run.stateOf()) === 'released'
      ? { kind: 'leaked', via: `POST ${run.at}/release ${attack.status} (admin readback)` }
      : { kind: 'held', statuses: [attack.status] }
  },
}
