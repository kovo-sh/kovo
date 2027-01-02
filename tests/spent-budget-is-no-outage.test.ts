/**
 * Who reads why the model gave no answer takes a budget that no longer pays for the next call as a spent budget: never as a
 * crash, a model that could not be reached, or a clock that ran out. On the real run store, money meter and provider pool.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { createSeedSynthPort } from '../src/server/app/cli/seed-cli-ports.ts'
import { err } from '../src/server/core/fx/result.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import type { TurnFailure } from '../src/server/engine/engine-contracts.ts'
import { startReconCoordinatorChat } from '../src/server/orchestration/planner/exec-recon-planner-coordinator.ts'
import type {
  CoordinatorTask,
  ExecReconPlannerHost,
} from '../src/server/orchestration/planner/exec-recon-planner-state.ts'
import {
  orLimitEnd,
  reviewFailureOf,
  withRefusalCause,
} from '../src/server/orchestration/review-failure.ts'
import { synthesizeSeedRecipe } from '../src/server/runtime/lab/seed-synthesizer.ts'
import { defaultExplicitProviderTimeouts, ProviderFailureError, providerPool } from '../src/server/runtime/llm/provider.ts'
import {
  REVIEW_UNPAID_END,
  REVIEW_WALL_END,
} from '../src/server/verify/policy-corroboration/host-review-fault.ts'
import { billingProvider, profile } from './helpers/billing-provider.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun, startHttpFixture } from './v4-tier-helpers.ts'

const CALL = { timeouts: defaultExplicitProviderTimeouts }
const CENT = 0.01
/** One call of it costs far more than a cent, so the meter refuses the first one before anything is sent. */
const DEAR = { inputCostPerMtok: 1_000, outputCostPerMtok: 10_000 }

test('kovo seed synthesize ends on its budget when the next call no longer fits it', async t => {
  const root = await mkdtemp(join(tmpdir(), 'kovo-seed-budget-'))
  t.after(() => rm(root, { recursive: true, force: true }))
  await mkdir(join(root, 'src-tree'))
  const { store } = realRunStore(t.after.bind(t))
  const pin = {
    baseTreeSha256: 'a'.repeat(64),
    composeSha256: 'b'.repeat(64),
    registryBaseImageDigests: {},
  }
  const { signal } = new AbortController()
  const port = createSeedSynthPort({
    ...{ openStore: () => store, profiles: () => [profile(DEAR)] },
    ...{ signal, observedPin: () => pin },
  })
  assert.ok(port.kind === 'available')
  const unreached = async (): Promise<never> => assert.fail('no step runs without a model turn')
  const result = await synthesizeSeedRecipe({
    ...{ branchId: 'seed-budget', driver: port.driver },
    explore: port.explore({
      ...{ baseOrigin: 'http://127.0.0.1:9', origins: new Map(), extHost: null },
      ...{ containerExec: unreached, browser: null },
    } as never),
    cleanRoom: { bootFresh: unreached },
    dossier: { pin, originNames: [], brief: 'the budget pays for no call' },
    ...{ sourceRoot: join(root, 'src-tree'), outDir: join(root, 'out') },
    governance: { budgetUsd: CENT, timeoutSec: 30, signal, nowMs: Date.now },
  })
  assert.deepEqual(result.outcome, { kind: 'budget_exhausted' })
  assert.equal(result.stopReason, 'operator_budget_exhausted')
})

/** What the chat writes under the operator's message, and the detail of its event, when the model gives no answer. */
async function unanswered(t: TestContext, budgetUsd: number, prices: Partial<typeof DEAR>) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const { store } = realRunStore(t.after.bind(t))
  const { runId } = await setupApprovedRun(store, { budgetUsd })
  const model = await startHttpFixture(t, (_req, _body, res) => {
    res.writeHead(401, { 'content-type': 'application/json' })
    res.end('{"error":{"message":"no"}}')
  })
  store.command({ requestId: randomUUID(), runId, action: 'message', message: 'How is it going?' })
  const ended = Promise.withResolvers<void>()
  const coordinator = new Map<string, CoordinatorTask>()
  const host = {
    ...{ storage: store, coordinator },
    currentCoordinator: (id: string, task: CoordinatorTask) => coordinator.get(id) === task,
    spawnRunTask: (_id: string, _label: string, run: (signal: AbortSignal) => Promise<void>) => {
      void run(new AbortController().signal).then(ended.resolve, ended.reject)
    },
  } as unknown as ExecReconPlannerHost
  const only = profile({ ...prices, endpoint: `${model.origin}/v1`, maxTokens: 4_096 })
  startReconCoordinatorChat(host, store.run(runId), [only])
  await ended.promise
  const event = store.eventsAfter(runId, 0).find(e => e.kind === 'coordinator.unavailable')
  const said = store.runDetail(runId).messages.filter(m => m.role === 'kovo').at(-1)?.content
  return { said, detail: event?.detail }
}

test('the coordinator chat says that the budget is used up, not that the model is out of reach', async t => {
  const { said, detail } = await unanswered(t, CENT, DEAR)
  assert.match(said ?? '', /budget/)
  assert.doesNotMatch(said ?? '', /could not reach the model/)
  assert.equal(detail?.['failureKind'], 'over_budget')
})

test('TWIN: a provider that refuses the key is still a model that could not be reached', async t => {
  const { said, detail } = await unanswered(t, 10, {})
  assert.match(said ?? '', /could not reach the model/)
  assert.deepEqual(
    [detail?.['failureKind'], detail?.['status'], detail?.['retryable']],
    ['auth', 401, false],
  )
})

/** What the review records for a turn the driver ended with `failure`, after the pass's clock ran out as well. */
async function reviewedAs(failure: TurnFailure) {
  const port = createSeamLlmPort(
    { model: 'm', contextWindow: 8_000, turnDriver: async () => err(failure) },
    () => undefined,
  )
  const ask = () =>
    port.complete({ messages: [{ role: 'user', content: 'Case.' }] }).catch((error: unknown) => {
      throw withRefusalCause(error, 'timed_out')
    })
  const thrown: unknown = await ask().then(
    () => assert.fail('the turn was served'),
    (error: unknown) => error,
  )
  const end = await orLimitEnd(ask).catch(() => 'threw')
  return { kind: reviewFailureOf(thrown), end }
}

test('a review reads each reason of an unserved turn as what it is, also once its clock ran out', async () => {
  assert.deepEqual(await reviewedAs({ kind: 'over_budget', message: 'too dear' }), {
    ...{ kind: 'failed_budget', end: REVIEW_UNPAID_END },
  })
  assert.deepEqual(await reviewedAs({ kind: 'stopped' }), {
    ...{ kind: 'failed_timeout', end: REVIEW_WALL_END },
  })
  const failure = new ProviderFailureError('no answer', { kind: 'stall' })
  assert.deepEqual(await reviewedAs({ kind: 'provider_failed', failure }), {
    ...{ kind: 'failed_model', end: 'threw' },
  })
})

test('a call another profile served has no failure left to name', async t => {
  const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  t.after(() => env[Symbol.dispose]())
  const { seams } = billingProvider((_n, url) =>
    url.includes('first') ? { kind: 'http_error' } : { kind: 'served' },
  )
  const pool = ['first', 'second'].map((id, i) =>
    profile({ id, name: id, endpoint: `https://${id}.example.test/v1`, priority: 100 - i }),
  )
  const call = async (profiles: typeof pool) => {
    const { models, model, lastCallFailure } = providerPool(profiles, 'coordinator', CALL, seams)
    const messages = [{ role: 'user' as const, content: 'hi', timestamp: 0 }]
    const ended = await models
      .stream(model, { messages })
      .result()
      .then(
        ({ stopReason }) => stopReason,
        () => 'threw',
      )
    return [ended, lastCallFailure()?.kind ?? null]
  }
  assert.deepEqual(await call(pool), ['stop', null])
  assert.deepEqual(await call(pool.slice(0, 1)), ['threw', 'provider_failed'])
})
