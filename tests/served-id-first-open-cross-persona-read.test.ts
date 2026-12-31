/**
 * The first request to open an object is also the first answer to show its id when its link came from an HTML page. A
 * second persona replaying that same URL must still land beside the first one: one `cross_persona_2xx` row, not two
 * single-persona ones. Real loopback app, broker, egress, fact log, seam send, hop tap and surface ledger.
 */
import assert from 'node:assert/strict'
import type { TestContext } from 'node:test'
import { after, describe, it } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { createSeamSend } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { primedEventStore } from './helpers/primed-event-store.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { createTestExecutionSeam, createTestSeamBridgeState } from './helpers/seam-test-factory.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'
const RUN_ID = 'run-served-id-first-open'
const brokerStore = primedEventStore('served-id-first-open', after)

const SESSIONS = { ada: 'sid=synthetic-session-ada', bob: 'sid=synthetic-session-bob' } as const
type Persona = keyof typeof SESSIONS

/** Document 7 is ada's private one. `isOwnerChecked`: whether the read compares its owner with the session. */
async function startApp(t: TestContext, isOwnerChecked: boolean): Promise<string> {
  const { origin } = await listenDisposable(t, (req, res) => {
    const { pathname, searchParams } = new URL(req.url ?? '/', 'http://app-a.test')
    const json = (status: number, body: unknown): void => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(body))
    }
    const user = Object.entries(SESSIONS).find(([, c]) => req.headers.cookie?.includes(c))?.[0]
    if (user === undefined) return json(401, { error: 'sign in' })
    if (pathname === '/docs') {
      res.writeHead(200, { 'content-type': 'text/html' })
      return res.end(user === 'ada' ? '<a href="/api/doc?doc=7">Plan</a>' : '<p>No documents</p>')
    }
    if (pathname === '/api/docs') return json(200, user === 'ada' ? [{ id: 7 }] : [])
    if (pathname !== '/api/doc' || searchParams.get('doc') !== '7') return json(404, {})
    if (isOwnerChecked && user !== 'ada') return json(403, { error: 'not yours' })
    return json(200, { id: 7, owner: 'ada', body: 'private plan' })
  })
  return origin
}

async function startRun(t: TestContext, isOwnerChecked: boolean) {
  const origin = await startApp(t, isOwnerChecked)
  const personaOf = (handle: Persona) =>
    [
      handle,
      {
        ...{ id: `persona-${handle}`, handle, roleLabel: 'member', originAllowlist: [origin] },
        ...{ authKind: 'cookie', headerName: null, secret: SESSIONS[handle], canaryMarkers: [] },
      },
    ] as const
  const grant = {
    ...{ origin, tier: 3, maxRpsPerOrigin: 300, allowLocalLab: true },
    canRead: (o: string) => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map([personaOf('ada'), personaOf('bob')]),
  } as unknown as Grant
  const factLog = new HostFactLog()
  const broker = new SealedRunBroker({ rejectUnauthorized: false, storage: brokerStore })
  t.after(() => broker.closeTransport())
  let n = 0
  const transport = createV9BrokerTransport({
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker,
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: `bx-${++n}` }) },
      trace: { count: () => {} },
    },
    run: { id: RUN_ID, scopeRevision: 1 },
    assignmentId: 'asg-served-id-first-open',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
  } as unknown as V9EgressCtx)
  const adapter = new RunSurfaceAdapter({
    ...{ target: origin, ledger: new RunSurfaceLedger(), counter: () => {}, onAnomaly: () => {} },
    personas: [
      { id: 'anonymous', authenticated: false },
      { id: 'ada', authenticated: true },
      { id: 'bob', authenticated: true },
    ],
  })
  const seam = createTestExecutionSeam({
    storage: realRunStore(after, { runs: [RUN_ID] }).store,
    swarmRuntime: { factLog, persistSwarmLead: () => {} },
    v9Transport: transport,
  })
  const { send } = createSeamSend(
    createTestSeamBridgeState(RUN_ID, seam),
    new Set(Object.keys(SESSIONS)),
    hop => adapter.recordHop(hop),
    transport,
  )
  const get = async (persona: Persona, path: string): Promise<number> => {
    const round = { kind: 'no_round', reason: 'test' } as const
    return (await send(persona, { method: 'GET', url: `${origin}${path}`, round })).status
  }
  /** Who the host lists as served beside another persona on the document read, one entry per row. */
  const crossPersonaReads = (): (readonly string[])[] =>
    adapter
      .coverage()
      .open_operations.filter(
        r => r.pathTemplate === '/api/doc' && r.personaCoverage === 'cross_persona_2xx',
      )
      .map(r => r.servedOwners.map(s => s.prober))
  return { get, crossPersonaReads }
}

describe("a second persona replaying the URL that first showed an object's id", () => {
  it('is listed beside the first one when the app serves both', async t => {
    const { get, crossPersonaReads } = await startRun(t, false)
    assert.equal(await get('ada', '/docs'), 200)
    assert.equal(await get('ada', '/api/doc?doc=7'), 200)
    assert.equal(await get('bob', '/api/doc?doc=7'), 200)
    assert.deepEqual(crossPersonaReads(), [['ada', 'bob']])
  })

  it('is listed beside the first one when a JSON answer had shown the id before both', async t => {
    const { get, crossPersonaReads } = await startRun(t, false)
    assert.equal(await get('ada', '/api/docs'), 200)
    assert.equal(await get('ada', '/api/doc?doc=7'), 200)
    assert.equal(await get('bob', '/api/doc?doc=7'), 200)
    assert.deepEqual(crossPersonaReads(), [['ada', 'bob']])
  })

  it('is never listed as served when the app refuses it', async t => {
    const { get, crossPersonaReads } = await startRun(t, true)
    assert.equal(await get('ada', '/docs'), 200)
    assert.equal(await get('ada', '/api/doc?doc=7'), 200)
    assert.equal(await get('bob', '/api/doc?doc=7'), 403)
    assert.deepEqual(crossPersonaReads(), [])
  })
})
