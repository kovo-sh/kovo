/**
 * Who reads why the model gave no answer takes a budget that no longer pays for the next call as a spent budget: never as a
 * crash, a model that could not be reached, or a clock that ran out. On the real run store, money meter and provider pool.
 */
import assert from 'node:assert/strict'
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { createSeedSynthPort } from '../src/server/app/cli/seed-cli-ports.ts'
import { err } from '../src/server/core/fx/result.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import type { TurnFailure } from '../src/server/engine/engine-contracts.ts'
import {
  orLimitEnd,
  reviewFailureOf,
  withRefusalCause,
} from '../src/server/orchestration/review-failure.ts'
import { LabExternalServicesHost } from '../src/server/runtime/lab/lab-external-host.ts'
import { synthesizeSeedRecipe } from '../src/server/runtime/lab/seed-synthesizer.ts'
import {
  defaultExplicitProviderTimeouts,
  ProviderFailureError,
  providerPool,
} from '../src/server/runtime/llm/provider.ts'
import {
  REVIEW_UNPAID_END,
  REVIEW_WALL_END,
} from '../src/server/verify/policy-corroboration/host-review-fault.ts'
import { type Answer, billingProvider, profile } from './helpers/billing-provider.ts'
import { realRunStore } from './helpers/real-run-store.ts'
import { withEnv } from './helpers/with-env.ts'

const CALL = { timeouts: defaultExplicitProviderTimeouts }
const CENT = 0.01
/** One call of it costs far more than a cent, so the meter refuses the first one before anything is sent. */
const DEAR = { inputCostPerMtok: 1_000, outputCostPerMtok: 10_000 }

test('kovo seed synthesize ends on its budget when the next call no longer fits it', async t => {
  const root = await mkdtemp(join(tmpdir(), 'kovo-seed-budget-'))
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
  const extHost = await LabExternalServicesHost.create(
    { issuer: 'http://idp.lab.test/', tokenLifetimeSec: 300, captureBudgetBytes: 1 << 20 },
    {
      ...{ statePath: join(root, 'ext.json'), socketDir: root },
      ...{ loopback: 'disabled', nowMs: () => Date.now() },
    },
  )
  t.after(async () => {
    await extHost.close()
    await rm(root, { recursive: true, force: true })
  })
  const unreached = async (): Promise<never> => assert.fail('no step runs without a model turn')
  const result = await synthesizeSeedRecipe({
    ...{ branchId: 'seed-budget', driver: port.driver },
    explore: port.explore({
      ...{ baseOrigin: 'http://127.0.0.1:9', origins: new Map(), extHost },
      containerExec: { kind: 'denied', reason: 'no --allow-exec in this test' },
      browser: { kind: 'unavailable', reason: 'no browser in this test' },
    }),
    cleanRoom: { bootFresh: unreached },
    dossier: { pin, originNames: [], brief: 'the budget pays for no call' },
    ...{ sourceRoot: join(root, 'src-tree'), outDir: join(root, 'out') },
    governance: { budgetUsd: CENT, timeoutSec: 30, signal, nowMs: Date.now },
  })
  assert.deepEqual(result.outcome, { kind: 'budget_exhausted' })
  assert.equal(result.stopReason, 'operator_budget_exhausted')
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

/** How one call of a pool of `size` profiles ended, and the failure it left to name. */
async function endedCall(answers: { first: Answer; second: Answer }, size = 2) {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
  const { seams } = billingProvider((_n, url) =>
    url.includes('first') ? answers.first : answers.second,
  )
  const pool = ['first', 'second']
    .slice(0, size)
    .map((id, i) =>
      profile({ id, name: id, endpoint: `https://${id}.example.test/v1`, priority: 100 - i }),
    )
  const { models, model, lastCallFailure } = providerPool(pool, 'coordinator', CALL, seams)
  const messages = [{ role: 'user' as const, content: 'hi', timestamp: 0 }]
  const ended = await models
    .stream(model, { messages })
    .result()
    .then(
      ({ stopReason }) => stopReason,
      () => 'threw',
    )
  const failure = lastCallFailure()
  return [ended, failure?.kind === 'provider_failed' ? failure.failure.kind : failure]
}

const OUTAGE: Answer = { kind: 'http_error' }

test('a call another profile served has no failure left to name', async () => {
  assert.deepEqual(await endedCall({ first: OUTAGE, second: { kind: 'served' } }), ['stop', null])
  assert.deepEqual(await endedCall({ first: OUTAGE, second: OUTAGE }, 1), ['threw', 'server'])
})

test('a call is never explained by the failure of a profile that another one took over from', async () => {
  assert.deepEqual(await endedCall({ first: OUTAGE, second: { kind: 'filtered' } }), [
    'error',
    null,
  ])
  const cut = await endedCall({ first: OUTAGE, second: { kind: 'cut' } })
  assert.deepEqual(cut, ['error', 'stream_drop'], 'the last profile broke off midway')
})
