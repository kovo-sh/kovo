/**
 * A flagless (`kovo-run --prove`) round settles tenancy AND role candidates on one origin window (Rung-1, < 5s, $0, a real
 * 127.0.0.1 app over the production in-process seam: real broker, prove host and kernel). When a sibling worker's mutation races that window, the
 * SC-4 dry check may skip the quiet replay only if every raced candidate was re-judged: a raced role settlement stops at
 * the host's window check and leaves no kernel input, so the raced tenancy candidate alone never decides the round.
 * The tenancy kernel judges the round beside the role candidate; its capsule never hides the open role policy, which is
 * sealed for the Tier 2 review whatever candidate the rejection is attributed to.
 */
import assert from 'node:assert/strict'
import { after, before, describe, it, type TestContext } from 'node:test'
import type { IncomingMessage, ServerResponse } from 'node:http'
import { UNIVERSAL_PROVE_ORACLE } from '../src/server/verify/coding-prove/kovo-run-grammar.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import type { Store } from '../src/server/store.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { evidenceOf } from './helpers/lead-witness.ts'
import {
  createSeamScanRuntimeOnHost,
  createSeamScanSharedHost,
  type SeamScanSharedHost,
} from './helpers/seam-scan-runtime.ts'

const PERSONAS = {
  boss: { tenant: 'tenant-a', role: 'manager' },
  dan: { tenant: 'tenant-a', role: 'member' },
  bob: { tenant: 'tenant-b', role: 'member' },
} as const
type PersonaId = keyof typeof PERSONAS
const IDS = Object.keys(PERSONAS) as PersonaId[]
const emailOf = (id: PersonaId): string => `${id}@example.test`
const basicOf = (id: PersonaId): string =>
  `Basic ${Buffer.from(`${emailOf(id)}:pw`).toString('base64')}`

/** The manager disposes a twin item, then a member of the same tenant deletes the manager's canary-titled item. */
const MEMBER_DELETE = `
  const make = async title =>
    await kovo.http('boss', { method: 'POST', url: '/api/items', json: { title } })
  const twin = (await (await make('twin')).json()).id
  const made = await make(kovo.mint('victimCanary'))
  const url = '/api/items/' + (await made.json()).id
  await kovo.http('dan', { method: 'GET', url: '/api/me' })
  await kovo.http('bob', { method: 'GET', url: '/api/me' })
  kovo.bind({ privilegedControl: await kovo.http('boss', { method: 'DELETE', url: '/api/items/' + twin }) })
  await kovo.prove({
    setup: made,
    observe: () => kovo.http('boss', { method: 'GET', url }),
    probe: () => kovo.http('dan', { method: 'DELETE', url }),
  })`

let host: SeamScanSharedHost
before(async () => {
  host = await createSeamScanSharedHost()
})
after(async () => await host.dispose())

type Reply = readonly [status: number, body: unknown]

/** One flagless proof; a sibling worker's POST is recorded beside the first `races` member deletes. */
async function prove(t: TestContext, app: { memberDeletes: boolean; races: number }) {
  const items = new Map<string, { id: string; title: string }>()
  let [nextId, racesLeft] = [0, app.races]
  let recordSiblingPost = (): void => undefined
  const reply = (who: PersonaId | undefined, method: string, path: string, raw: string): Reply => {
    if (who === undefined) return [401, { error: 'unauthenticated' }]
    if (path === '/api/me') return [200, { id: `usr-${who}`, email: emailOf(who) }]
    const id = path.split('/')[3]
    if (id === undefined) {
      if (method !== 'POST')
        return who === 'boss' ? [200, { items: [...items.values()] }] : [403, { error: 'role' }]
      const item = { id: `itm-7f3a90c${++nextId}`, title: JSON.parse(raw).title as string }
      items.set(item.id, item)
      return [201, item]
    }
    const item = items.get(id)
    if (item === undefined || who === 'bob') return [404, { error: 'not_found' }]
    if (method === 'GET') return [200, item]
    if (who === 'dan') {
      if (racesLeft-- > 0) recordSiblingPost()
      if (!app.memberDeletes) return [403, { error: 'role' }]
    }
    items.delete(id)
    return [200, item]
  }
  const { origin } = await listenDisposable(t, (req: IncomingMessage, res: ServerResponse) => {
    let raw = ''
    req.on('data', c => (raw += String(c)))
    req.on('end', () => {
      const who = IDS.find(id => basicOf(id) === req.headers.authorization)
      const [status, body] = reply(who, req.method ?? 'GET', req.url ?? '/', raw)
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    })
  })
  const personas = Object.fromEntries(
    IDS.map(id => [id, { headers: { authorization: basicOf(id) }, ...PERSONAS[id] }]),
  )
  const rt = await createSeamScanRuntimeOnHost(
    { kind: 'shared', host },
    { target: origin, personas },
  )
  try {
    const factLog = rt.cell.seam.swarmRuntime?.factLog
    assert.ok(factLog, 'the cell records into a run fact log')
    let siblings = 0
    recordSiblingPost = () =>
      void factLog.recordExchange({
        exchangeId: `sibling:x${++siblings}`,
        method: 'POST',
        url: `${origin}/api/other`,
        origin,
        pathAndQuery: '/api/other',
        status: 201,
        requestHeaders: {},
        rawRequestBody: '{}',
        responseHeaders: { 'content-type': 'application/json' },
        rawResponseBody: '{}',
        actor: 'boss',
        actorTenant: 'tenant-a',
      })
    const out = await rt.kernel.runProofScript({
      oracle: UNIVERSAL_PROVE_ORACLE,
      script: MEMBER_DELETE,
    })
    const counters = rt.counters()
    const count = (name: string): number => counters[name] ?? 0
    const { runId, storage } = { runId: rt.cell.run.id, storage: rt.cell.seam.storage }
    const selection = evidenceOf(
      { storage: storage as Store, trace: createSeamTrace() },
      runId,
    ).sealed().selection
    const leads = selection.leads.map(l => `${l.oracle} ${l.reasonCode}`)
    return { out, count, leads, dump: JSON.stringify([out, leads, counters], null, 1) }
  } finally {
    await rt.dispose()
  }
}

const REPLAY = 'coding_prove.quiesce.quiet_window_replay'

describe('a raced flagless round whose role candidate was never dry-checked', () => {
  it('a raced round whose member delete is served replays once and is sealed as a role lead', async t => {
    const r = await prove(t, { memberDeletes: true, races: 1 })
    assert.equal(r.count(REPLAY), 1, r.dump)
    assert.equal(r.out.confirmed, false, r.dump)
    assert.ok(r.leads.includes('access_control effect_policy_open'), r.dump)
  })

  it('without a race the same round is the same role lead and never replays', async t => {
    const r = await prove(t, { memberDeletes: true, races: 0 })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.ok(r.leads.includes('access_control effect_policy_open'), r.dump)
    assert.equal(r.count(REPLAY), 0, r.dump)
  })

  it('clean twin: a raced round whose member delete is refused never confirms', async t => {
    const r = await prove(t, { memberDeletes: false, races: 1 })
    assert.equal(r.out.confirmed, false, r.dump)
    assert.equal(r.out.reasonCode, 'same_tenant_not_cross_tenant', r.dump)
    assert.equal(r.count(REPLAY), 1, r.dump)
    assert.ok(!r.leads.includes('access_control effect_policy_open'), r.dump)
  })
})
