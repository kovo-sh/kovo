/**
 * The limits of a run on the real `Execution`, `Store` and `RequestBroker`: a spent budget pauses the run before any work,
 * a raised one lets it go on, every recorded request counts, and requests to one origin keep the pace of the run.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { virtualHostRuntime } from './helpers/virtual-host-runtime.ts'
import {
  makePublicGrant,
  makeStore,
  setupApprovedRun,
  startHttpFixture,
  startMockLlmServer,
  withEnv,
} from './v4-tier-helpers.ts'
import { placeRun } from './helpers/place-run.ts'

for (const spent of ['spent_requests = budget_requests', 'spent_usd = budget_usd'])
  test(`a run with ${spent} is paused before it asks the model or the target`, async t => {
    const { origin, requests } = await startHttpFixture(t, (_req, _body, res) => res.end('ok'))
    const model = await startMockLlmServer(t, () => ({ type: 'text', text: 'done' }))
    const { storage } = makeStore(t)
    await saveModelProfile(
      {
        ...{ name: 'M', endpoint: model.endpoint, model: 'm', protocol: 'responses' },
        ...{ key: 'sk-budget-12345678', priority: 100, enabled: true, contextWindow: 128_000 },
        ...{ maxTokens: 4096, thinkingLevel: 'low', roleAffinity: 'any' },
        ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok: 0 },
      },
      storage,
      { skipConnectionCheck: true },
    )
    const { runId } = await setupApprovedRun(storage, { seeds: [origin] })
    storage.client.prepare(`UPDATE runs SET ${spent} WHERE id = ?`).run(runId)
    placeRun(storage, runId, { phase: 'investigation', status: 'running' })
    const settled = Promise.withResolvers<void>()
    storage.onRunEvent(runId, ({ kind }) => {
      if (kind === 'report.partial') settled.resolve()
    })
    const engine = new Execution(storage)
    await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' }, async () => {
      engine.start()
      engine.wake()
      await settled.promise
      await engine.stop()
    })
    assert.equal(storage.run(runId).status, 'budget_paused')
    assert.deepEqual([model.calls.length, requests.length], [0, 0])
  })

test('a raised budget lets a paused run go on', async t => {
  const { storage } = makeStore(t)
  const { runId } = await setupApprovedRun(storage, { budgetUsd: 1, budgetRequests: 10 })
  placeRun(storage, runId, { status: 'budget_paused' })
  const raise = {
    action: 'raise_budget',
    budgetUsd: 10,
    budgetRequests: 500,
    resume: true,
  } as const
  storage.command({ requestId: randomUUID(), runId, ...raise })
  const run = storage.run(runId)
  assert.deepEqual([run.budgetUsd, run.budgetRequests, run.status], [10, 500, 'running'])
})

test('every recorded request counts against the run', async t => {
  const { storage } = makeStore(t)
  const { runId, run } = await setupApprovedRun(storage, { budgetRequests: 12 })
  const { id: assignmentId } = storage.makeWorker(run, 'investigation', run.candidates[0], 't', 'o')
  const record = (times: number) => {
    for (let i = 0; i < times; i += 1)
      storage.recordExchange({
        ...{ runId, assignmentId, scopeRevision: 1, method: 'GET', pathAndQuery: `/${i}` },
        ...{ origin: 'http://127.0.0.1:9', finalOrigin: 'http://127.0.0.1:9', redirectOrigins: [] },
        ...{ personaHandle: null, status: 200, mediaType: 'text/plain', reqHeaders: {} },
        ...{ respHeaders: {}, body: 'ok', extent: 'whole', durationMs: 1 },
      })
    storage.flushNow()
    return [storage.run(runId).spentRequests, storage.checkBudgetExceeded(runId)]
  }
  assert.deepEqual(record(11), [11, false])
  assert.deepEqual(record(1), [12, true])
})

test('twelve requests at 5 per second take more than a second of the broker clock, at 200 they do not', async () => {
  const origin = 'https://app.example.invalid'
  const elapsedAt = async (maxRpsPerOrigin: number) => {
    const runtime = virtualHostRuntime()
    const sentAt: number[] = []
    const broker = new SealedRunBroker({
      runtime,
      resolve: async () => [{ address: '93.184.216.34', family: 4 }],
      transport: async () => {
        sentAt.push(runtime.monotonicNow())
        return { status: 200, headers: {}, body: 'ok' }
      },
      source: 'fixture response',
    })
    let isDone = false
    const all = (async () => {
      for (let i = 0; i < 12; i += 1)
        await broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            egress: { plane: 'script_http', roundId: null },
            ...{ origin, method: 'GET', pathAndQuery: `/rps/${i}` },
          },
          makePublicGrant(origin, { maxRpsPerOrigin }),
          new AbortController().signal,
        )
    })().finally(() => (isDone = true))
    while (!isDone) await runtime.advance(1)
    await all
    assert.equal(sentAt.length, 12)
    return sentAt.at(-1)! - sentAt[0]!
  }
  const [paced, free] = [await elapsedAt(5), await elapsedAt(200)]
  assert.ok(paced >= 1000, `${paced} ms at 5 per second`)
  assert.ok(free < 1000, `${free} ms at 200 per second`)
})
