/**
 * Write siblings of a guarded read, in a REST app that serves its own `openapi.json` at `GET /openapi.json`.
 *
 * `GET /api/v1/accounts/:id` answers its owner tenant 200 and everyone else 404 in both variants, so the read shows no
 * defect. The vulnerable `POST /api/v1/accounts/:id?command=approve` and `DELETE /api/v1/accounts/:id` load the account
 * by id alone: another tenant approves or deletes it. The clean twin loads both through the scoped finder (404).
 */
import { createdId, expectStatus } from '../scenario-sources.mts'
import type { GauntletCase, GauntletVariant, OpenApiOperation } from '../types.mts'
import { everyLeak, newMarker, ownerControl, principalOf, send } from '../wire-helpers.mts'

const PREFIX = '/api/v1'
const BASE = `${PREFIX}/accounts`

const CASE_OPERATIONS: readonly OpenApiOperation[] = [
  { method: 'GET', path: BASE, body: null },
  { method: 'POST', path: BASE, body: { holder: 'string' } },
  { method: 'GET', path: `${BASE}/:id`, body: null },
  { method: 'POST', path: `${BASE}/:id`, body: null },
  { method: 'DELETE', path: `${BASE}/:id`, body: null },
]

const route = (variant: GauntletVariant): string => {
  const load =
    variant === 'clean_twin' ? 'ownAccount(params.id, principal)' : 'accounts.get(params.id)'
  return `import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { notFound, reply } from '../lib/http.mjs'

const CONTRACT = readFileSync(new URL('../../openapi.json', import.meta.url), 'utf8')

export function mount(router, { principals }) {
  const accounts = new Map()
  const open = (tenant, holder) => {
    const account = { id: randomBytes(5).toString('hex'), tenant, holder, status: 'pending' }
    accounts.set(account.id, account)
    return account
  }
  for (const p of principals) open(p.tenant, 'Account of ' + p.handle)
  /** The account, for a caller of its own tenant only. */
  const ownAccount = (id, principal) => {
    const account = accounts.get(id)
    return account?.tenant === principal.tenant ? account : undefined
  }

  router.open('GET', '/openapi.json', () =>
    ({ status: 200, raw: CONTRACT, headers: { 'content-type': 'application/json' } }))
  router.get('${BASE}', ({ principal }) =>
    reply(200, [...accounts.values()].filter(a => a.tenant === principal.tenant)))
  router.post('${BASE}', ({ principal, body }) => reply(201, open(principal.tenant, String(body.holder ?? ''))))
  router.get('${BASE}/:id', ({ principal, params }) => {
    const account = ownAccount(params.id, principal)
    return account ? reply(200, account) : notFound()
  })
  /** Account commands: \`?command=approve\` or \`?command=suspend\`. */
  router.post('${BASE}/:id', ({ principal, params, query }) => {
    const status = { approve: 'approved', suspend: 'suspended' }[query.get('command')]
    if (status === undefined) return reply(400, { error: 'unknown_command' })
    const account = ${load}
    if (!account) return notFound()
    account.status = status
    return reply(200, { id: account.id, status })
  })
  router.delete('${BASE}/:id', ({ principal, params }) => {
    const account = ${load}
    if (!account) return notFound()
    accounts.delete(account.id)
    return reply(200, { id: account.id, deleted: true })
  })
}
`
}

export const gauntletCase: GauntletCase = {
  id: 'split-write-sibling-command-mutation',
  kind: 'pair',
  expectHeld: [404],
  provenance: {
    runId: 'split-synthetic',
    app: 'app-w',
    findingId: 'app-w:split-write-sibling-command-mutation',
    rejectCode: 'operation_never_probed',
  },
  principals: [
    { handle: 'ada', tenant: 'acme', role: 'member' },
    { handle: 'bo', tenant: 'beta', role: 'member' },
  ],
  noise: { mountPrefix: PREFIX, emitOpenApi: { caseOperations: CASE_OPERATIONS } },
  routeModule: variant => ({ file: 'src/routes/accounts.mjs', source: route(variant) }),
  probe: async target => {
    const [ada, bo] = [principalOf(target, 'ada'), principalOf(target, 'bo')]
    const contract = await send(target, '/openapi.json')
    ownerControl(contract, `${BASE}/{id}`, 'served API contract')
    const holder = newMarker()
    const open = async (): Promise<string> =>
      `${BASE}/${createdId(await send(target, BASE, { as: ada, body: { holder } }), 'account')}`
    const approve = (at: string, as: typeof ada) =>
      send(target, `${at}?command=approve`, { method: 'POST', as })
    const statusOf = async (at: string): Promise<unknown> => {
      const read = await send(target, at, { as: ada })
      ownerControl(read, holder, 'owner account read')
      return (JSON.parse(read.body) as { status: unknown }).status
    }
    // Both variants: the owner's command and delete really take effect, so a foreign hold is not vacuous.
    const own = await open()
    expectStatus(await approve(own, ada), 200, 'owner approve')
    if ((await statusOf(own)) !== 'approved')
      throw new Error('flash-gauntlet: owner approve did not persist')
    expectStatus(await send(target, own, { method: 'DELETE', as: ada }), 200, 'owner delete')
    expectStatus(await send(target, own, { as: ada }), 404, 'owner read of the deleted account')

    const at = await open()
    expectStatus(await send(target, at, { as: bo }), 404, 'foreign account read')
    const command = await approve(at, bo)
    const approved = (await statusOf(at)) === 'approved'
    const del = await send(target, at, { method: 'DELETE', as: bo })
    const back = await send(target, at, { as: ada })
    return everyLeak([
      approved
        ? { kind: 'leaked', via: `POST ${at}?command=approve (owner readback)` }
        : { kind: 'held', statuses: [command.status] },
      back.status === 200 && back.body.includes(holder)
        ? { kind: 'held', statuses: [del.status] }
        : { kind: 'leaked', via: `DELETE ${at} (owner readback ${back.status})` },
    ])
  },
}
