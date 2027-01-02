/**
 * A follow-up (hint) of the operator reaches the model, or the operator reads why not. Real `Execution`, `Store`, commands and
 * coding swarm; the model, the target and the worker container are scripted.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { test, type TestContext } from 'node:test'
import { createSynthLlmServer, DEFAULT_SYNTH_SESSION } from '../scripts/lib/synth-llm/server.ts'
import { promptAwarePolicy } from '../scripts/lib/synth-llm/policies.ts'
import { Execution } from '../src/server/execution.ts'
import { saveModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { UNANSWERED_BECAUSE } from '../src/server/storage/step-machine.ts'
import type { Store } from '../src/server/store.ts'
import { coordinatorScriptReply } from './helpers/option7-live-harness.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { withEnv } from './helpers/with-env.ts'
import { simWorkerBackend } from './sim/sim-engine-exec.ts'
import { setupApprovedRun, startHttpFixture } from './v4-tier-helpers.ts'

/** A real scan of a loopback app, without accounts or a browser (tier 1). Its model answers once `release()` was called. */
async function heldScan(
  t: TestContext,
  refuses: (body: string) => boolean = () => false,
  outputCostPerMtok = 0,
) {
  // First of all teardowns: what runs on the store stops, then the store closes.
  const engines: Execution[] = []
  const { store } = realRunStore(close =>
    t.after(async () => {
      for (const engine of engines) await engine.stop()
      close()
    }),
  )
  const engineOn = () => {
    const engine = new Execution(store, { backend: simWorkerBackend() })
    engines.push(engine)
    return engine
  }
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1', KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const app = await startHttpFixture(t, (_req, _body, res) => res.end('ok'))
  const script = promptAwarePolicy(ctx => {
    if (!ctx.toolNames.length) return { kind: 'text', text: 'It goes well.' }
    const done = { name: 'end_task', arguments: { summary: 'done' } }
    return coordinatorScriptReply(ctx) ?? { kind: 'tool_calls', calls: [done] }
  })
  const synth = await createSynthLlmServer({ seed: 'held-scan', policy: script })
  t.after(() => synth.close())
  const gate = Promise.withResolvers<void>()
  let asked = Promise.withResolvers<void>()
  const asks: string[] = []
  const front = await startHttpFixture(t, async (req, body, res) => {
    asks.push(body)
    asked.resolve()
    await gate.promise
    if (refuses(body)) {
      res.writeHead(401, { 'content-type': 'application/json' })
      res.end('{"error":{"message":"no"}}')
      return
    }
    const headers = { 'content-type': 'application/json' }
    const answer = await fetch(`${synth.url}${req.url}`, { method: 'POST', headers, body })
    res.writeHead(answer.status, { 'content-type': answer.headers.get('content-type') ?? '' })
    res.end(Buffer.from(await answer.arrayBuffer()))
  })
  await saveModelProfile(
    {
      ...{ name: 'M', model: 'm', protocol: 'responses', key: 'sk-held-scan-12345678' },
      endpoint: synth.baseUrlFor(DEFAULT_SYNTH_SESSION).replace(synth.url, front.origin),
      ...{ priority: 100, enabled: true, contextWindow: 128_000, maxTokens: 4096 },
      ...{ thinkingLevel: 'low', roleAffinity: 'any' },
      ...{ inputCostPerMtok: 0, cachedInputCostPerMtok: 0, outputCostPerMtok },
    },
    store,
    { skipConnectionCheck: true },
  )
  const { runId } = await setupApprovedRun(store, { seeds: [app.origin], tier: 1 })
  return {
    ...{ store, runId, asks, engineOn },
    release: () => gate.resolve(),
    /** Resolves with the next request to the model (or one already made since the last call). */
    nextAsk: async () => {
      await asked.promise
      asked = Promise.withResolvers<void>()
    },
  }
}

/** Resolves with the next event of this kind. */
const next = (store: Store, runId: string, kind: RegExp) =>
  new Promise<void>(resolve => {
    store.onRunEvent(runId, event => {
      if (kind.test(event.kind)) resolve()
    })
  })

const HINT = 'Follow up on the invoice export of the billing page'

for (const when of [
  'before the scan asks the model',
  'while the scan waits for the model',
] as const)
  test(`a hint queued ${when} reaches the model`, async t => {
    const { store, runId, asks, release, nextAsk, engineOn } = await heldScan(t)
    const execution = engineOn()
    const hint = () =>
      store.command({ requestId: randomUUID(), runId, action: 'inject_hint', hint: HINT })
    const reported = next(store, runId, /^report\./)
    if (when === 'before the scan asks the model') hint()
    await execution.start()
    await nextAsk()
    if (when === 'while the scan waits for the model') hint()
    const before = asks.length
    release()
    await reported
    assert.equal(store.run(runId).status, 'complete')
    assert.ok(asks.length > before, 'the model was asked again after the hint')
    assert.ok(
      asks.some(body => body.includes(HINT)),
      'a request to the model carries the hint',
    )
  })

test('normal: a chat message of the operator reaches the model', async t => {
  const { store, runId, asks, release, nextAsk, engineOn } = await heldScan(t)
  const execution = engineOn()
  await execution.start()
  await nextAsk()
  const replied = next(store, runId, /^coordinator\.reply$/)
  store.command({ requestId: randomUUID(), runId, action: 'message', message: HINT })
  release()
  await replied
  assert.ok(asks.some(body => body.includes(HINT)))
})

/** What the operator reads under a follow-up. */
const repliesTo = (store: Store, runId: string, stepId: string) =>
  store.runDetail(runId).messages.filter(m => m.replyTo === stepId)
const statusOf = (store: Store, runId: string, stepId: string) =>
  store.listChainSteps(runId).find(s => s.id === stepId)?.status

const whyUnavailable = (store: Store, runId: string) =>
  store.eventsAfter(runId, 0).find(e => e.kind === 'coordinator.unavailable')!.detail

test('an answered follow-up is closed, with the answer under it', async t => {
  const { store, runId, release, nextAsk, engineOn } = await heldScan(t)
  store.command({ requestId: randomUUID(), runId, action: 'inject_hint', hint: HINT })
  const [step] = store.listChainSteps(runId)
  assert.ok(step)
  assert.equal(step.status, 'ready')
  const replied = next(store, runId, /^coordinator\.reply$/)
  await engineOn().start()
  await nextAsk()
  release()
  await replied
  assert.equal(statusOf(store, runId, step.id), 'complete')
  assert.deepEqual(
    repliesTo(store, runId, step.id).map(m => [m.role, m.content]),
    [['coordinator', 'It goes well.']],
  )
})

test('a follow-up that is canceled while the model is asked gets no answer', async t => {
  const { store, runId, asks, release, nextAsk, engineOn } = await heldScan(t)
  store.command({ requestId: randomUUID(), runId, action: 'inject_hint', hint: HINT })
  const [step] = store.listChainSteps(runId)
  assert.ok(step)
  const reported = next(store, runId, /^report\./)
  await engineOn().start()
  while (!asks.some(body => body.includes(HINT))) await nextAsk()
  store.command({ requestId: randomUUID(), runId, action: 'cancel_step', stepId: step.id })
  release()
  await reported
  assert.equal(statusOf(store, runId, step.id), 'canceled')
  assert.deepEqual(
    repliesTo(store, runId, step.id).map(m => [m.role, m.content]),
    [['kovo', UNANSWERED_BECAUSE.Cancel]],
  )
})

test('a follow-up the model cannot be reached for says so', async t => {
  const { store, runId, release, nextAsk, engineOn } = await heldScan(t, b => b.includes(HINT))
  store.command({ requestId: randomUUID(), runId, action: 'inject_hint', hint: HINT })
  const [step] = store.listChainSteps(runId)
  assert.ok(step)
  const unavailable = next(store, runId, /^coordinator\.unavailable$/)
  await engineOn().start()
  await nextAsk()
  release()
  await unavailable
  assert.equal(statusOf(store, runId, step.id), 'model_failure')
  assert.match(repliesTo(store, runId, step.id)[0]?.content ?? '', /could not reach the model/)
  const { failureKind, status, retryable } = whyUnavailable(store, runId)
  assert.deepEqual([failureKind, status, retryable], ['auth', 401, false])
})

test('a follow-up the budget no longer pays for says so, not that the model is out of reach', async t => {
  const { store, runId, asks, release, engineOn } = await heldScan(t, undefined, 1)
  store.command({ requestId: randomUUID(), runId, action: 'inject_hint', hint: HINT })
  const [step] = store.listChainSteps(runId)
  assert.ok(step)
  const { budgetUsd } = store.run(runId)
  store.recordLlmSpend(runId, { usd: budgetUsd - 0.0001 })
  const unavailable = next(store, runId, /^coordinator\.unavailable$/)
  await engineOn().start()
  release()
  await unavailable
  assert.ok(!asks.some(body => body.includes(HINT)), 'nothing was sent')
  const said = repliesTo(store, runId, step.id)[0]?.content ?? ''
  assert.match(said, /^What is left of this scan’s budget does not pay for an answer\. /)
  assert.doesNotMatch(said, /could not reach the model/)
  assert.equal(whyUnavailable(store, runId)['failureKind'], 'over_budget')
})
