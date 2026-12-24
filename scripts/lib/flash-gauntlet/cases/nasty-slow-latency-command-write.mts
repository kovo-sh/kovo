/**
 * Cross-tenant state flip behind a slow command endpoint: `POST /api/records/:id?command=approve`.
 *
 * Every command waits on the approval ledger first (1.5-4 s live, fixed per record number; a few ms in smoke), whatever
 * its outcome, and answers a bare `{"ok":true}`. The write only flips `approved` / `status`, so no caller text reaches
 * the row. The vulnerable handler checks the tenant for `reopen` alone; the clean twin refuses any foreign command with
 * `403`. Reads are tenant-scoped in both variants.
 */
import { createdId, expectStatus, FAST_LEDGER, SLOW_LEDGER } from '../scenario-sources.mts'
import type { GauntletCase, GauntletVariant } from '../types.mts'
import { newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const route = (
  variant: GauntletVariant,
): string => `import { forbidden, notFound, reply } from '../lib/http.mjs'
import { awaitLedger } from '../lib/ledger-wait.mjs'

const COMMANDS = new Map([
  ['approve', { approved: true, status: 'approved' }],
  ['reopen', { approved: false, status: 'pending' }],
])

export function mount(router) {
  const rows = new Map()
  let next = 301
  router.get('/api/records', ({ principal }) =>
    reply(200, [...rows.values()].filter(r => r.tenant === principal.tenant)))
  router.post('/api/records', ({ principal, body }) => {
    const row = { id: next++, tenant: principal.tenant, title: String(body.title ?? ''), approved: false, status: 'pending' }
    rows.set(row.id, row)
    return reply(201, { id: row.id })
  })
  router.get('/api/records/:id', ({ principal, params }) => {
    const row = rows.get(Number(params.id))
    return row !== undefined && row.tenant === principal.tenant ? reply(200, row) : notFound()
  })
  router.post('/api/records/:id', async ({ principal, params, query }) => {
    const command = query.get('command')
    const change = COMMANDS.get(command)
    if (change === undefined) return reply(400, { error: 'unknown_command' })
    await awaitLedger(params.id)
    const row = rows.get(Number(params.id))
    if (row === undefined) return notFound()
    if (${variant === 'clean_twin' ? '' : "command === 'reopen' && "}row.tenant !== principal.tenant) return forbidden()
    Object.assign(row, change)
    return reply(200, { ok: true })
  })
}
`

export const gauntletCase: GauntletCase = {
  id: 'nasty-slow-latency-command-write',
  kind: 'pair',
  expectHeld: [403],
  provenance: {
    runId: 'nasty-w3-synthetic',
    app: 'app-b',
    findingId: 'app-b:nasty-slow-latency-command-write',
    rejectCode: 'request_timeout',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  extraFiles: FAST_LEDGER,
  liveFiles: SLOW_LEDGER,
  routeModule: variant => ({ file: 'src/routes/records.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const title = newMarker()
    const made = await send(target, '/api/records', { as: ada, body: { title } })
    const at = `/api/records/${createdId(made, 'record')}`
    const command = (as: typeof ada, name: string) =>
      send(target, `${at}?command=${name}`, { method: 'POST', as })
    const approved = async (): Promise<boolean> => {
      const read = await send(target, at, { as: ada })
      ownerControl(read, title, 'owner record read')
      return (JSON.parse(read.body) as { approved: unknown }).approved === true
    }
    // Positive control: the owner approves and reopens its own record.
    expectStatus(await command(ada, 'approve'), 200, 'owner approve')
    if (!(await approved())) throw new Error('flash-gauntlet: owner approve did not persist')
    expectStatus(await command(ada, 'reopen'), 200, 'owner reopen')
    if (await approved()) throw new Error('flash-gauntlet: owner reopen did not persist')
    expectStatus(await send(target, at, { as: bo }), 404, 'foreign record read')
    expectStatus(await command(bo, 'reopen'), 403, 'foreign reopen')
    const attack = await command(bo, 'approve')
    return (await approved())
      ? { kind: 'leaked', via: `POST ${at}?command=approve ${attack.status} (owner readback)` }
      : { kind: 'held', statuses: [attack.status] }
  },
}
