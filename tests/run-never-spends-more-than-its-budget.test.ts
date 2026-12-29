/**
 * A run's budget is a hard line. The provider here bills the dearest answer the request allows (every byte a token, the
 * whole output ceiling), and keeps its own bill: that bill, not Kovo's own count, is what must stay within the budget.
 */
import assert from 'node:assert/strict'
import { globSync, readFileSync } from 'node:fs'
import { test } from 'node:test'
import { resolveRunWallClockBudget } from '../src/server/run-safety-budgets.ts'
import { createSafetyJudgeLlmCall } from '../src/server/boundary/transport/approval-judge-llm.ts'
import { disposeRunSpendHolds, runSpendMeter } from '../src/server/engine/llm-spend-ledger.ts'
import { makeFreshProviderCall } from '../src/server/remediation/patch-workflow-generate.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import { LlmCallOverBudgetError } from '../src/server/runtime/llm/provider.ts'
import { Store } from '../src/server/store.ts'
import {
  billingProvider,
  driverOn,
  DUST_USD,
  ORIGIN,
  profile,
  runWith,
} from './helpers/billing-provider.ts'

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
    () => 8,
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
  const { bill, seams } = billingProvider(
    () => ({ kind: 'served' }),
    () => 4,
  )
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
  const spend = runSpendMeter(storage, runId, { part: 'main', turnsPerCall: 0 })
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

test('a run paused at its budget says why, and only a raised budget resumes it', async t => {
  const { storage, runId } = await runWith(t, 5)
  storage.recordLlmSpend(runId, { usd: 5 })
  assert.equal(storage.checkBudgetExceeded(runId, 'session_ends'), true)
  assert.equal(storage.run(runId).status, 'running', 'a live session still judges what it found')
  assert.equal(storage.checkBudgetExceeded(runId), true)
  assert.equal(storage.run(runId).status, 'budget_paused')
  const said = storage.eventsAfter(runId, 0).find(e => e.kind === 'run.budget_paused')
  assert.match(String(said?.message), /USD spend budget reached \(\$5\.00 \/ \$5\.00\)\./)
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
