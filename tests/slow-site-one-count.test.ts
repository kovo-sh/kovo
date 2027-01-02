/**
 * One count decides that a site is too slow: the operator's own (`KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS`). The engine's sends
 * and the broker's own requests feed the same per-run breaker, each failed request counts once, and a pause is said once.
 *
 * Real on both sides: the engine's transport and the real broker, over a loopback app whose `/hang` never answers.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { composeRun } from '../src/server/app/compose/compose-run.ts'
import { PersonaAuthManager } from '../src/server/boundary/auth/persona-auth.ts'
import {
  BrokerCircuitOpen,
  type Grant,
  type RequestBroker,
} from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { sendThroughHostBreaker } from '../src/server/boundary/transport/origin-budget-breaker.ts'
import {
  OriginRecoveryGate,
  originRecoveryGates,
} from '../src/server/boundary/transport/run-keyed-feed.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { createLlmTurnSource } from '../src/server/orchestration/run-session-turn-sources.ts'
import { openRunSession } from '../src/server/orchestration/run-session.ts'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { closeScan } from './helpers/close-scan.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { realEgressContext } from './helpers/real-egress-context.ts'
import { realGrant } from './helpers/real-grant.ts'
import { ORIGIN } from './helpers/review-lead-premise-fixture.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { withEnv } from './helpers/with-env.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const COOLDOWN_MS = 1_000

/** The operator's settings, until the test ends; each request gets the shortest time limit there is. */
function operator(t: TestContext, limit: number): void {
  const env = withEnv({
    KOVO_V9_MAX_CONSECUTIVE_TIMEOUTS: String(limit),
    KOVO_V9_HTTP_TIMEOUT_MS: '1000',
    KOVO_V9_HOST_QUARANTINE_COOLDOWN_MS: String(COOLDOWN_MS),
  })
  t.after(() => env[Symbol.dispose]())
}

async function slowApp(t: TestContext) {
  const hits: string[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    hits.push(req.url ?? '')
    req.resume()
    if (req.url !== '/hang') res.end('{}')
  })
  return { origin, hits }
}

const brokerGet = async (
  broker: RequestBroker,
  grant: Grant,
  { origin, runId }: { readonly origin: string; readonly runId: string },
  pathAndQuery: string,
  signal: AbortSignal = AbortSignal.timeout(4_000),
) => {
  const { status } = await broker.executeHttp(
    {
      ...{ hopCustody: 'host_choreography', egress: { plane: 'script_http', roundId: null } },
      ...{ origin, method: 'GET', pathAndQuery, runId, timeoutMs: 1_000 },
    },
    grant,
    signal,
  )
  return status
}

/** A scan of the app: `get` is a send of the engine, `own` a request the broker makes outside the engine. */
async function scan(t: TestContext, limit: number) {
  operator(t, limit)
  const app = await slowApp(t)
  const { origin } = app
  const of = realGrant(t, { origins: [origin], maxRpsPerOrigin: 200 })
  const http = createV9BrokerTransport(realEgressContext(of))
  const get = async (path: string) => {
    const res = await http({
      ...{ origin, method: 'GET', path, headers: {}, hopCustody: 'isolated_prove' },
      round: { kind: 'no_round', reason: 'test' },
    })
    return res.ok ? res.value.status : res.error.kind
  }
  const own = (path: string, signal?: AbortSignal) =>
    brokerGet(of.broker, of.grant, { origin, runId: of.run.id }, path, signal)
  const hang = (n: number, send: (path: string) => Promise<unknown> = get) =>
    Promise.allSettled(Array.from({ length: n }, () => send('/hang')))
  const said = () => {
    of.stored.store.flushNow()
    return of.stored.store.eventsAfter(of.run.id, 0).filter(e => e.kind === 'host.quarantined')
  }
  const breaker = of.graph.originBudgetBreaker
  const row = () => breaker.originStats().find(st => st.origin === origin)
  return { ...app, of, get, own, hang, said, breaker, row }
}

const cooledDown = () => new Promise(done => setTimeout(done, COOLDOWN_MS + 50))

test('the operator allows ten timeouts: after four the next request is still sent', async t => {
  const s = await scan(t, 10)
  await s.hang(4)
  assert.deepEqual([s.row()?.timeouts, s.row()?.consecutiveTimeouts], [4, 4], 'each counts once')
  assert.equal(await s.get('/ok'), 200)
  assert.equal(s.said().length, 0)
})

test('the tenth timeout gives the site up, once, and the report knows it', async t => {
  const s = await scan(t, 10)
  await s.hang(10)
  assert.equal(s.hits.length, 10)
  const [event, ...more] = s.said()
  assert.equal(more.length, 0)
  assert.equal(event?.detail.consecutiveTimeouts, 10)
  assert.deepEqual([s.row()?.quarantined, s.row()?.timeouts], [true, 10])
  assert.equal(await s.get('/ok'), 'quarantined')
  assert.equal(s.hits.length, 10, 'nothing is sent to a site that is given up')
  assert.equal(s.said().length, 1)
})

test('a request before the run is composed already follows the operator', async t => {
  operator(t, 10)
  const app = await slowApp(t)
  const broker = new SealedRunBroker({ originBudgetBreaker: {} })
  const runId = `slow-${randomUUID()}`
  t.after(async () => {
    runAllRunDisposers(runId)
    await broker.closeTransport()
  })
  const grant: Grant = {
    ...{ origin: app.origin, tier: 2, maxRpsPerOrigin: 200, allowLocalLab: true },
    ...{ canRead: o => o === app.origin, audit: () => undefined },
  }
  const at = { origin: app.origin, runId }
  await Promise.allSettled(Array.from({ length: 4 }, () => brokerGet(broker, grant, at, '/hang')))
  assert.equal(await brokerGet(broker, grant, at, '/ok'), 200)
})

test('the one trial request after a pause reaches the site, and its answer ends the pause', async t => {
  const s = await scan(t, 1)
  await s.hang(1)
  await cooledDown()
  assert.equal(await s.get('/ok'), 200)
  assert.equal(s.row()?.quarantined, false)
})

test('a trial that times out goes on with the same pause', async t => {
  const s = await scan(t, 1)
  await s.hang(1)
  await cooledDown()
  await s.hang(1)
  assert.equal(s.hits.length, 2, 'the trial was sent')
  assert.equal(s.said().length, 1)
  assert.equal(await s.get('/ok'), 'quarantined')
})

test('timeouts outside the engine count too, and the engine says the pause', async t => {
  const s = await scan(t, 2)
  await s.hang(2, s.own)
  assert.equal(s.row()?.quarantined, true)
  assert.equal(await s.get('/ok'), 'quarantined')
  assert.equal(await s.get('/ok'), 'quarantined')
  assert.equal(s.said().length, 1)
  await assert.rejects(s.own('/ok'), BrokerCircuitOpen)
  assert.equal(s.hits.length, 2)
})

test('a time limit only the engine sees counts, one request after another', async t => {
  const s = await scan(t, 3)
  const hooks = { aborted: () => false, emitQuarantined: () => undefined }
  const send = () =>
    sendThroughHostBreaker(s.breaker, requireCanonicalOrigin(s.origin), hooks, () =>
      s.own('/hang', AbortSignal.timeout(100)),
    )
  for (let i = 1; i <= 3; i += 1) {
    await assert.rejects(send())
    assert.equal(s.row()?.consecutiveTimeouts, i)
  }
  assert.equal(s.row()?.quarantined, true)
})

test('a cancelled trial outside the engine is no answer of the site', async t => {
  const s = await scan(t, 1)
  await s.hang(1)
  await cooledDown()
  await assert.rejects(s.own('/hang', AbortSignal.timeout(50)))
  assert.equal(s.hits.length, 2, 'the trial was sent')
  assert.equal(s.row()?.quarantined, true)
  assert.equal(await s.own('/ok'), 200, 'the next request is the trial')
  assert.equal(s.row()?.quarantined, false)
})

test('a site that is seen to be back is open again', async t => {
  const s = await scan(t, 4)
  const gate = new OriginRecoveryGate()
  t.after(originRecoveryGates.register(s.of.run.id, gate))
  t.after(() => gate.dispose())
  await s.hang(5) // five also open the circuit, which is what listens for the recovery
  assert.equal(s.row()?.quarantined, true)
  gate.suspect(s.origin)
  gate.settle(s.origin, 'recovered')
  assert.equal(s.row()?.quarantined, false)
  assert.equal(await s.get('/ok'), 200)
})

test('a site found dead before the session stays closed, and that is said once', async t => {
  for (const before of [0, 3, 4]) {
    await t.test(`${before} timeouts before the session`, async t => {
      operator(t, 4)
      const s = await closeScan(t)
      const broker = new SealedRunBroker({
        ...{ originBudgetBreaker: {}, resolve: async () => [{ address: '127.0.0.1', family: 4 }] },
        transport: async () => {
          throw Object.assign(new Error('no answer'), { name: 'TimeoutError' })
        },
      })
      t.after(() => broker.closeTransport())
      const grant: Grant = {
        ...{ origin: ORIGIN, tier: 2, maxRpsPerOrigin: 200, allowLocalLab: true },
        ...{ canRead: o => o === ORIGIN, audit: () => undefined },
      }
      for (let i = 0; i < before; i += 1)
        await assert.rejects(
          brokerGet(broker, grant, { origin: ORIGIN, runId: s.runId }, '/'),
          /no answer/,
        )
      s.compose() // puts the run in its session phase
      const run = s.storage.run(s.runId)
      const graph = composeRun(
        {
          ...{ storage: s.storage, broker, personaAuth: new PersonaAuthManager() },
          canaryBroker: new CanaryBroker({ storage: s.storage }),
          ...{ profiles: [], signal: new AbortController().signal, maxDurationMs: 60_000 },
          permitted: () => true,
          priorQuarantine: () => [
            {
              ...{ origin: ORIGIN, source: 'phase0_dead_host', cause: 'transport_timeout' },
              detail: 'transport_error:TimeoutError',
            },
          ],
        },
        run,
      )
      openRunSession(graph, run, createLlmTurnSource(), sourceDirOf(graph.storage, run.id))
      assert.equal(graph.originBudgetBreaker.isQuarantined(ORIGIN), true)
      s.storage.flushNow()
      const said = s.storage.eventsAfter(s.runId, 0).filter(e => e.kind === 'host.quarantined')
      assert.equal(said.length, 1)
      assert.equal(said[0]?.detail.source, 'phase0_dead_host', 'and why')
      assert.equal(said[0]?.detail.consecutiveTimeouts, 4, 'the first timeouts count')
    })
  }
})
