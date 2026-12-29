/**
 * A run's budget is a hard line. The provider here bills the dearest answer the request allows (every byte a token, the
 * whole output ceiling), and keeps its own bill: that bill, not Kovo's own count, is what must stay within the budget.
 */
import assert from 'node:assert/strict'
import { globSync, readFileSync, rmSync } from 'node:fs'
import { test, type TestContext } from 'node:test'
import { resolveRunWallClockBudget } from '../src/server/run-safety-budgets.ts'
import { createSafetyJudgeLlmCall } from '../src/server/boundary/transport/approval-judge-llm.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { checkRunLimit, assertRunLimit } from '../src/server/engine/live-egress.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { disposeRunSpendHolds, runSpendMeter } from '../src/server/engine/llm-spend-ledger.ts'
import type { V9LiveMetrics } from '../src/server/engine/live-bootstrap.ts'
import { makeFreshProviderCall } from '../src/server/remediation/patch-workflow-generate.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { LlmCallOverBudgetError } from '../src/server/runtime/llm/provider.ts'
import { Store } from '../src/server/store.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { testRunHorizon } from './helpers/synth-turn-driver.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const ORIGIN = 'https://models.example.test'
/** Float dust of a few hundred additions, far below a billable amount. */
const DUST_USD = 1e-9

const profile = (over: Partial<ResolvedModelProfile> = {}): ResolvedModelProfile => ({
  id: 'cheap',
  name: 'cheap',
  endpoint: `${ORIGIN}/v1`,
  model: 'priced-model',
  protocol: 'responses',
  key: 'inert-budget-fixture-key',
  enabled: true,
  priority: 100,
  contextWindow: 128_000,
  maxTokens: 2_000,
  thinkingLevel: 'off',
  roleAffinity: 'any',
  inputCostPerMtok: 1,
  cachedInputCostPerMtok: 0.1,
  outputCostPerMtok: 10,
  healthState: 'closed',
  cooldownUntil: null,
  lastError: null,
  ...over,
})

type Answer =
  | { readonly kind: 'served'; readonly shareOfMost?: number }
  | { readonly kind: 'cut' }
  | { readonly kind: 'http_error' }
  /** Under way until the test ends: a process that died here never learns the charge. */
  | { readonly kind: 'never_ends' }

const sse = (events: readonly Record<string, unknown>[]): string =>
  events.map(e => `event: ${String(e.type)}\ndata: ${JSON.stringify(e)}\n\n`).join('')

/** A provider that charges the most each request allows, times `priceFactor` for an upstream dearer than the profile says. */
function billingProvider(answerOf: (n: number, url: string) => Answer, priceFactor = 1) {
  const bill = { usd: 0, calls: 0, atOnce: 0, mostAtOnce: 0 }
  const fetchSeam: typeof fetch = async (input, init) => {
    const n = (bill.calls += 1)
    const answer = answerOf(n, String(input))
    const body = String(init?.body)
    const { max_output_tokens: maxOutput } = JSON.parse(body) as { max_output_tokens: number }
    // 1.25 = the cache-write rate of a profile that states none.
    const mostUsd = ((Buffer.byteLength(body) * 1.25 + maxOutput * 10) / 1e6) * priceFactor
    bill.atOnce += 1
    bill.mostAtOnce = Math.max(bill.mostAtOnce, bill.atOnce)
    try {
      await new Promise(resolve => setTimeout(resolve, 5))
      if (answer.kind === 'http_error')
        return Response.json({ error: { message: 'upstream failed' } }, { status: 500 })
      const usd = answer.kind === 'served' ? mostUsd * (answer.shareOfMost ?? 1) : mostUsd
      bill.usd += usd
      if (answer.kind === 'never_ends') await new Promise(() => undefined)
      const text = { type: 'output_text', text: 'done', annotations: [] }
      const item = { type: 'message', id: `m${n}`, role: 'assistant', content: [text] }
      const head = [
        { type: 'response.created', response: { id: `r${n}` } },
        { type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } },
        { type: 'response.content_part.added', output_index: 0, item_id: item.id, part: text },
        { type: 'response.output_text.delta', output_index: 0, item_id: item.id, delta: 'done' },
      ]
      const usage = { input_tokens: 10, output_tokens: 10, total_tokens: 20, cost: usd }
      const tail = [
        { type: 'response.output_item.done', output_index: 0, item },
        {
          type: 'response.completed',
          response: { id: `r${n}`, status: 'completed', output: [item], usage },
        },
      ]
      return new Response(sse(answer.kind === 'cut' ? head : [...head, ...tail]), {
        headers: { 'content-type': 'text/event-stream' },
      })
    } finally {
      bill.atOnce -= 1
    }
  }
  return { bill, seams: { fetch: fetchSeam } }
}

async function runWith(t: TestContext, budgetUsd: number) {
  const dir = storeScratchDir('kovo-hard-budget-')
  const storage = openPrimedStore(dir)
  const { runId } = await setupApprovedRun(storage, { budgetUsd })
  t.after(() => {
    disposeRunScope(runId)
    if (storage.client.isOpen) storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, storage, runId }
}

function driverOn(
  storage: Store,
  runId: string,
  seams: { fetch: typeof fetch },
  pool: readonly ResolvedModelProfile[] = [profile()],
) {
  const metrics: V9LiveMetrics = {
    ...{ probesSent: 0, costUsd: 0, tokens: 0, confirmedPersisted: 0 },
    ...{ startedAt: Date.now(), terminationReason: 'completed' },
  }
  const { signal } = new AbortController()
  const deadlineMs = Date.now() + 600_000
  const limits = { signal, storage, runtime: liveHostRuntime }
  const driver = createV9TurnDriver({
    ...{ runtime: liveHostRuntime, storage, signal, providerSeams: seams, pool, secrets: [] },
    ...{ run: storage.run(runId), metrics, horizon: testRunHorizon(deadlineMs) },
    maxTransportRetries: 0,
    checkRunLimit: () => checkRunLimit(limits, runId, metrics, deadlineMs),
    assertRunLimit: () => assertRunLimit(limits, runId, metrics, deadlineMs),
  })
  /** One turn: `served`, `refused` (its most no longer fits) or `failed` (the provider). */
  const turn = async (
    branchId: string,
    chars = 1_000,
  ): Promise<'served' | 'refused' | 'failed'> => {
    const request = {
      ...{ asset: { assetId: 'a' }, branchId, turn: 0, toolNames: [], role: 'tactical' },
      messages: [
        { role: 'system', content: 'Verify the operation.' },
        { role: 'user', content: 'x'.repeat(chars) },
      ],
    } as unknown as Option7TurnRequest
    try {
      return (await driver(request)).length > 0 ? 'served' : 'refused'
    } catch (err) {
      if (err instanceof LlmCallOverBudgetError) return 'refused'
      return 'failed'
    }
  }
  return { turn, metrics }
}

const count = <T>(all: readonly T[], one: T): number => all.filter(x => x === one).length

test('many calls at once, each charged the most it can cost: the bill never passes the budget', async t => {
  const { storage, runId } = await runWith(t, 0.25)
  const { bill, seams } = billingProvider(() => ({ kind: 'served' }))
  const { turn } = driverOn(storage, runId, seams)
  const ends = await Promise.all(Array.from({ length: 40 }, (_, i) => turn(`w${i}`)))
  const run = storage.run(runId)
  assert.ok(bill.usd <= 0.25 + DUST_USD, `billed $${bill.usd}`)
  assert.ok(bill.mostAtOnce > 1, 'the calls really overlapped')
  assert.ok(count(ends, 'served') >= 10 && count(ends, 'refused') > 0, ends.join())
  assert.ok(
    Math.abs(run.spentUsd - bill.usd) < DUST_USD,
    'the run is charged what the provider billed',
  )
  assert.ok(run.reservedUsd < DUST_USD, 'nothing stays set aside for a call whose cost is known')
  assert.ok(0.25 - bill.usd < 0.03, 'less than one more call is left over')
})

test('a call waits for money that calls under way give back, instead of ending the scan early', async t => {
  const { storage, runId } = await runWith(t, 0.05)
  const { bill, seams } = billingProvider(() => ({ kind: 'served', shareOfMost: 0.02 }))
  const { turn } = driverOn(storage, runId, seams)
  const ends = await Promise.all(Array.from({ length: 30 }, (_, i) => turn(`w${i}`)))
  assert.equal(count(ends, 'served'), 30, 'every call goes, although only two fit at a time')
  assert.ok(bill.mostAtOnce <= 2)
})

test('when a large call no longer fits, a smaller one still goes and the run is not stopped', async t => {
  const { storage, runId } = await runWith(t, 0.06)
  const { seams } = billingProvider(() => ({ kind: 'served' }))
  const { turn, metrics } = driverOn(storage, runId, seams)
  assert.equal(await turn('large', 60_000), 'refused')
  assert.equal(metrics.terminationReason, 'completed')
  assert.equal(storage.run(runId).status, 'running')
  assert.equal(await turn('small'), 'served')
})

test('failover to a dearer model is reserved at the dearer price', async t => {
  const { storage, runId } = await runWith(t, 0.25)
  const { bill, seams } = billingProvider(
    (_n, url) => ({ kind: url.includes('/dear/') ? 'served' : 'http_error' }),
    8,
  )
  const dear = profile({
    ...{ id: 'dear', name: 'dear', priority: 1, endpoint: `${ORIGIN}/dear/v1` },
    ...{ inputCostPerMtok: 8, cachedInputCostPerMtok: 0.8, outputCostPerMtok: 80 },
  })
  const { turn } = driverOn(storage, runId, seams, [profile(), dear])
  const ends = await Promise.all(Array.from({ length: 6 }, (_, i) => turn(`w${i}`)))
  assert.equal(count(ends, 'served'), 1)
  assert.ok(bill.usd <= 0.25 + DUST_USD, `billed $${bill.usd}`)
})

test('an OpenRouter model is reserved at the dearest upstream OpenRouter lists', async t => {
  const { storage, runId } = await runWith(t, 0.2)
  const { bill, seams } = billingProvider(() => ({ kind: 'served' }), 4)
  let lookups = 0
  const withListing: typeof fetch = async (input, init) => {
    if (!String(input).endsWith('/api/v1/models/vendor/priced-model/endpoints'))
      return seams.fetch(input, init)
    lookups += 1
    const pricing = (factor: number) => ({
      prompt: String((1.25 * factor) / 1e6),
      completion: String((10 * factor) / 1e6),
    })
    return Response.json({ data: { endpoints: [1, 4, 2].map(f => ({ pricing: pricing(f) })) } })
  }
  const routed = profile({
    endpoint: 'https://openrouter.ai/api/v1',
    model: 'vendor/priced-model',
  })
  const { turn } = driverOn(storage, runId, { fetch: withListing }, [routed])
  const ends = await Promise.all(Array.from({ length: 12 }, (_, i) => turn(`w${i}`)))
  assert.ok(bill.usd <= 0.2 + DUST_USD, `billed $${bill.usd}`)
  assert.ok(count(ends, 'served') >= 1)
  assert.equal(lookups, 1, 'asked once per run')
})

test('a cut-off call keeps its money set aside; an error answer gives all of it back', async t => {
  const { storage, runId } = await runWith(t, 0.25)
  const cutting = billingProvider(() => ({ kind: 'cut' }))
  const { turn } = driverOn(storage, runId, cutting.seams)
  await Promise.all(Array.from({ length: 40 }, (_, i) => turn(`w${i}`)))
  assert.ok(cutting.bill.usd <= 0.25 + DUST_USD, `billed $${cutting.bill.usd}`)
  const run = storage.run(runId)
  assert.ok(run.spentUsd + run.reservedUsd >= cutting.bill.usd - DUST_USD)

  const failing = await runWith(t, 0.25)
  const errors = billingProvider(() => ({ kind: 'http_error' }))
  assert.equal(await driverOn(failing.storage, failing.runId, errors.seams).turn('w'), 'failed')
  const after = failing.storage.run(failing.runId)
  assert.deepEqual([after.spentUsd, after.reservedUsd < DUST_USD], [0, true])
})

test('a restart in the middle of calls: what they may still be charged stays set aside', async t => {
  const { dir, storage, runId } = await runWith(t, 0.25)
  const before = billingProvider(n => ({ kind: n % 2 === 0 ? 'served' : 'never_ends' }))
  const first = driverOn(storage, runId, before.seams)
  const lost = Array.from({ length: 8 }, (_, i) => first.turn(`w${i}`))
  void Promise.allSettled(lost)
  while (before.bill.calls < 8 || before.bill.atOnce > 4)
    await new Promise(resolve => setTimeout(resolve, 5))

  // The dead process's memory is gone; a new one opens the same store.
  disposeRunSpendHolds(runId)
  disposeRunScope(runId)
  storage.close()
  const reopened = new Store(dir)
  t.after(() => reopened.close())
  assert.ok(reopened.run(runId).reservedUsd > 0)
  const later = billingProvider(() => ({ kind: 'served' }))
  const second = driverOn(reopened, runId, later.seams)
  const ends = await Promise.all(Array.from({ length: 40 }, (_, i) => second.turn(`n${i}`)))
  assert.ok(count(ends, 'served') > 0 && count(ends, 'refused') > 0)
  const billed = before.bill.usd + later.bill.usd
  assert.ok(billed <= 0.25 + DUST_USD, `billed $${billed} over both processes`)
})

test('the safety judge and the patch author ask the same meter before they send', async t => {
  const { storage, runId } = await runWith(t, 0.01)
  const spend = runSpendMeter(storage, runId, { turnsPerCall: 0 })
  const { bill, seams } = billingProvider(() => ({ kind: 'served' }))
  const judge = createSafetyJudgeLlmCall([profile()], {
    ...{ runId, signal: undefined, spend, fetch: seams.fetch },
  })
  const prompts = { systemPrompt: 'Judge.', userPrompt: 'A request.' }
  await assert.rejects(judge(prompts), LlmCallOverBudgetError)
  const patch = makeFreshProviderCall([profile()], 'patch-author', { runId, spend })
  await assert.rejects(patch(prompts), LlmCallOverBudgetError)
  assert.equal(bill.calls, 0)
})

test('every file that opens a model call hands over the meter of its run', () => {
  const opensCall = /\b(?:openProfileStream|openProviderPool|providerPool)\(/
  const files = globSync('src/server/**/*.ts').filter(file => {
    const source = readFileSync(file, 'utf8')
    return opensCall.test(source.replace(/^\s*(?:\/\/|\/?\*).*$/gm, ''))
  })
  assert.deepEqual(files.sort(), [
    'src/server/engine/live-turn-driver.ts', // root, workers, checkpoints, sub-agents, post-loop judges and reviewers
    'src/server/remediation/patch-workflow-generate.ts',
    'src/server/runtime/agent/agent-session.ts', // the coordinator chat
    'src/server/runtime/llm/provider-core-pool.ts', // the pool itself, and the connection test (no run)
    'src/server/runtime/llm/provider-core-stream.ts', // where the money is set aside
    'src/server/runtime/llm/provider.ts', // the safety judge
  ])
  const charges = globSync('src/server/**/*.ts').filter(file =>
    /\.recordLlmSpend\((?!\.\.\.args)/.test(readFileSync(file, 'utf8')),
  )
  assert.deepEqual(charges, ['src/server/engine/llm-spend-ledger.ts'], 'one meter')
})

test('a run paused short of its budget says why, and only a raised budget resumes it', async t => {
  const { storage, runId } = await runWith(t, 5)
  storage.recordLlmSpend(runId, { usd: 4.97 })
  storage.pauseAtUsdBudget(runId)
  assert.equal(storage.run(runId).status, 'budget_paused')
  const said = storage.eventsAfter(runId, 0).find(e => e.kind === 'run.budget_paused')
  assert.match(
    String(said?.message),
    /USD spend budget reached \(\$4\.97 \/ \$5\.00\); the rest cannot/,
  )
  const command = (input: object) =>
    storage.command({ requestId: crypto.randomUUID(), runId, ...input } as never)
  assert.throws(() => command({ action: 'resume' }), /Raise the run budget/)
  command({ action: 'raise_budget', budgetUsd: 10, resume: true })
  assert.equal(storage.run(runId).status, 'running')
})

test('one app with its source gets 25 minutes at any budget up to $25', () => {
  const minutes = (budgetUsd: number, approvedHosts = 1, mountedRepos = 1) =>
    resolveRunWallClockBudget({ budgetUsd, approvedHosts, mountedRepos, env: {} }).ms / 60_000
  assert.deepEqual(
    [1, 5, 10, 25].map(usd => minutes(usd)),
    [25, 25, 25, 25],
  )
  assert.equal(minutes(5, 1, 0), 25)
  assert.equal(minutes(31), 26, '10 seconds for each dollar above $25')
  assert.equal(minutes(25, 2), 25.75, 'a further host adds what it did')
  assert.equal(minutes(25, 1, 2), 25.5, 'and so does a further source')
  const asked = { budgetUsd: 25, approvedHosts: 1, mountedRepos: 1 }
  assert.equal(resolveRunWallClockBudget({ ...asked, explicitMs: 60_000, env: {} }).ms, 60_000)
  const env = { KOVO_MAX_DURATION_MS: '90000' }
  assert.equal(resolveRunWallClockBudget({ ...asked, env }).ms, 90_000)
})
