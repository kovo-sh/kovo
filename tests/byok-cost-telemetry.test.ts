/**
 * What a call on the user's own provider key (OpenRouter BYOK) costs, and where that is kept: the run's money meter and
 * `run_llm_costs`, the durable turn row, and the daily spend on the fleet dashboard. The provider wire is a scripted
 * fetch seam; store, transcript and dashboard script are the real ones.
 */
import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test, type TestContext } from 'node:test'
import { setImmediate as nextTick } from 'node:timers/promises'
import { promisify } from 'node:util'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { parseSessionId } from '../src/server/core/ids/custody-ids.ts'
import type { LlmCostShare } from '../src/server/core/ports/llm-spend.ts'
import { costSourceOfSum, readTurnUsage } from '../src/server/core/usage/turn-usage.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import { createStallCreditedRunTimeHorizon } from '../src/server/engine/coding-swarm/seam-contracts.ts'
import {
  createV9DurableTranscriptWriter,
  turnUsageMetadata,
} from '../src/server/engine/live-transcript-writer.ts'
import { createV9TurnDriver } from '../src/server/engine/live-turn-driver.ts'
import { disposeRunScope } from '../src/server/run-disposers.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { resolveOpenRouterGenerationMeta } from '../src/server/runtime/llm/provider-routing.ts'
import { SseUsageAccumulator } from '../src/server/runtime/llm/provider-stream.ts'
import { readSessionDb } from '../src/server/session-query/session-db.ts'
import { On } from '../src/server/storage/run-machine.ts'
import { Store } from '../src/server/store.ts'
import { storeScratchDir } from './helpers/store-scratch-root.ts'
import { openPrimedStore } from './helpers/store-template.ts'
import { withEnv } from './helpers/with-env.ts'
import { setupApprovedRun } from './v4-tier-helpers.ts'

const env = withEnv({ KOVO_OFFLINE: undefined, KOVO_NETWORK_FIXTURE: undefined })
after(() => env[Symbol.dispose]())

const ORIGIN = 'https://openrouter.ai'
const KEY = 'sk-or-fixture-key-000004'
const near = (actual: number | undefined, expected: number): void =>
  assert.ok(Math.abs((actual ?? Number.NaN) - expected) < 1e-12, `${actual} is not ${expected}`)

const PROFILE: ResolvedModelProfile = {
  ...{ id: 'prof-b', name: 'Router', endpoint: `${ORIGIN}/api/v1`, key: KEY },
  ...{ model: 'vendor/model-b', protocol: 'responses', priority: 100, enabled: true },
  ...{ contextWindow: 131_072, maxTokens: 4_096, thinkingLevel: 'off', roleAffinity: 'any' },
  ...{ inputCostPerMtok: 1, cachedInputCostPerMtok: 0.1, outputCostPerMtok: 2 },
  ...{ retention: 'none', region: 'any', healthState: 'closed' },
  ...{ cooldownUntil: null, lastError: null },
}
const TOKENS = {
  ...{ input_tokens: 1_000, output_tokens: 50 },
  input_tokens_details: { cached_tokens: 400 },
}
/** `TOKENS` at the rates of `PROFILE`. */
const TOKEN_RATE_USD = 0.00074

function served(usage: Record<string, unknown>, response: Record<string, unknown> = {}): Response {
  const id = 'gen-1'
  const content = [{ type: 'output_text', text: 'ok', annotations: [] }]
  const item = { type: 'message', id: 'msg_1', role: 'assistant', status: 'completed', content }
  const done = { id, status: 'completed', output: [item], usage, ...response }
  const frames = [
    { type: 'response.created', response: { id, status: 'in_progress' } },
    { type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } },
    { type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'ok' },
    { type: 'response.output_item.done', output_index: 0, item },
    { type: 'response.completed', response: done },
  ]
  return new Response(frames.map(f => `data: ${JSON.stringify(f)}\n\n`).join(''), {
    headers: { 'content-type': 'text/event-stream' },
  })
}

/** One run over a real store; `ask` is a swarm turn through the turn driver and the run's own money meter. */
async function scan(t: TestContext, reply: () => Response, generation: () => Response) {
  const dir = storeScratchDir('kovo-byok-')
  const storage = openPrimedStore(dir)
  t.after(() => {
    storage.close()
    rmSync(dir, { recursive: true, force: true })
  })
  const { runId } = await setupApprovedRun(storage)
  t.after(() => disposeRunScope(runId))
  const fetchImpl: typeof fetch = async (url, init) => {
    if (init?.method !== 'GET') return reply()
    return String(url).includes('/generation?') ? generation() : new Response(null, { status: 404 })
  }
  const runtime = liveHostRuntime
  const { signal } = new AbortController()
  const turnDriver = createV9TurnDriver({
    ...{ runtime, storage, signal, providerSeams: { fetch: fetchImpl } },
    ...{ run: storage.run(runId), pool: [PROFILE], secrets: [] },
    metrics: { costUsd: 0, tokens: 0, terminationReason: 'completed' },
    horizon: createStallCreditedRunTimeHorizon({
      ...{ baseDeadlineMs: runtime.wallNow() + 60_000, maxDurationMs: 60_000 },
      ...{ signal, runtime },
    }),
    ...{ checkRunLimit: () => null, assertRunLimit: () => undefined },
  })
  const llm = { model: PROFILE.model, contextWindow: PROFILE.contextWindow, turnDriver }
  const port = createSeamLlmPort(llm as Parameters<typeof createSeamLlmPort>[0], () => undefined)
  const ask = async () => {
    const res = await port.complete({ messages: [{ role: 'user', content: 'Verify it.' }] })
    for (let i = 0; i < 20; i += 1) await nextTick() // the detached generation lookup
    return res
  }
  return { dir, storage, runId, ask, costs: () => costRows(storage, runId) }
}

const costRows = (storage: Store, runId: string) =>
  storage.client
    .prepare(
      `SELECT upstream_provider, cost_source, calls, cached_input_tokens, cost_usd
       FROM run_llm_costs WHERE run_id = ? ORDER BY upstream_provider, cost_source`,
    )
    .all(runId)
    .map(row => ({ ...row }))

const notFound = (): Response => new Response(null, { status: 404 })

describe('the cost of a call on the own provider key', () => {
  const streamed = (usage: Record<string, unknown>) => {
    const accumulator = new SseUsageAccumulator()
    accumulator.feedData({ id: 'c', choices: [], usage })
    return accumulator.reportedCostSnapshot()
  }
  const looked = async (data: Record<string, unknown>) => {
    const reply = async () => Response.json({ data: { provider_name: 'HostA', ...data } })
    const meta = await resolveOpenRouterGenerationMeta(ORIGIN, KEY, 'gen-1', reply)
    assert.ok(meta)
    return meta.costUsd
  }
  const both = async (feeUsd: number, rest: Record<string, unknown>) => [
    streamed({ cost: feeUsd, ...rest }),
    await looked({ total_cost: feeUsd, ...rest }),
  ]

  test('is the router fee plus what the upstream charged', async () => {
    const whole = { cost_details: { upstream_inference_cost: 0.04 } }
    for (const cost of await both(0, { is_byok: true, ...whole })) near(cost, 0.04)
    for (const cost of await both(0.002, { is_byok: true, ...whole })) near(cost, 0.042)
  })

  test('adds up the two parts where the sum is missing, under the names of either protocol', async () => {
    for (const [input, output] of [
      ['upstream_inference_prompt_cost', 'upstream_inference_completions_cost'],
      ['upstream_inference_input_cost', 'upstream_inference_output_cost'],
    ] as const) {
      const cost_details = { upstream_inference_cost: null, [input]: 0.03, [output]: 0.01 }
      for (const cost of await both(0.002, { is_byok: true, cost_details })) near(cost, 0.042)
      const half = { [input]: 0.03 }
      assert.deepEqual(await both(0.002, { is_byok: true, cost_details: half }), [
        undefined,
        undefined,
      ])
    }
  })

  test('is read from the top level of a generation record', async () => {
    near(await looked({ is_byok: true, total_cost: 0.002, upstream_inference_cost: 0.04 }), 0.042)
  })

  test('is unknown without the upstream charge: a fee alone is no price', async () => {
    assert.deepEqual(await both(0, { is_byok: true }), [undefined, undefined])
    assert.deepEqual(await both(0.002, { is_byok: true }), [undefined, undefined])
  })

  test('stays the reported cost for every other call, whatever its details say', async () => {
    const cost_details = { upstream_inference_cost: 0.04 }
    for (const rest of [{}, { cost_details }, { is_byok: false, cost_details }])
      assert.deepEqual(await both(0.05, rest), [0.05, 0.05])
  })
})

describe('the run keeps who served its calls, and at what cost', () => {
  const byok = { is_byok: true, cost_details: { upstream_inference_cost: 0.04 } }

  test('the meter is charged fee plus upstream, and the costs add up per upstream', async t => {
    const usage = { ...TOKENS, cost: 0.002, ...byok }
    const s = await scan(t, () => served(usage, { provider: 'HostA' }), notFound)
    await s.ask()
    await s.ask()
    near(s.storage.run(s.runId).spentUsd, 0.084)
    const [row, ...others] = s.costs()
    assert.deepEqual(others, [])
    near(Number(row!.cost_usd), 0.084)
    assert.deepEqual(
      { ...row, cost_usd: 0 },
      {
        ...{ upstream_provider: 'HostA', cost_source: 'provider_reported' },
        ...{ calls: 2, cached_input_tokens: 800, cost_usd: 0 },
      },
    )
  })

  test('without the upstream charge the call is billed at token rates', async t => {
    const s = await scan(
      t,
      () => served({ ...TOKENS, cost: 0, is_byok: true }, { provider: 'HostA' }),
      notFound,
    )
    await s.ask()
    near(s.storage.run(s.runId).spentUsd, TOKEN_RATE_USD)
    assert.deepEqual(
      s.costs().map(row => [row.upstream_provider, row.cost_source, row.calls]),
      [['HostA', 'token_rates', 1]],
    )
  })

  test('a name learned only from the generation record moves the call, and nothing is charged twice', async t => {
    let generation = notFound
    const s = await scan(
      t,
      () => served({ ...TOKENS, cost: 0.01 }),
      () => generation(),
    )
    await s.ask()
    const row = { cost_source: 'provider_reported', calls: 1, cached_input_tokens: 400 }
    const unnamed = { upstream_provider: '', ...row, cost_usd: 0.01 }
    assert.deepEqual(s.costs(), [unnamed])
    generation = () => Response.json({ data: { provider_name: 'HostB', total_cost: 0.01 } })
    await s.ask()
    assert.deepEqual(s.costs(), [unnamed, { ...unnamed, upstream_provider: 'HostB' }])
    near(s.storage.run(s.runId).spentUsd, 0.02)
  })

  test('the last call taken out of a row removes it, and the rows go with their run', async t => {
    const s = await scan(t, () => served(TOKENS), notFound)
    const share: LlmCostShare = {
      ...{ upstreamProvider: null, costSource: 'token_rates' },
      ...{ calls: 1, cachedInputTokens: 3, usd: 0.5 },
    }
    s.storage.recordLlmSpend(s.runId, { usd: 0.5, shares: [share] })
    s.storage.recordLlmSpend(s.runId, {
      shares: [
        { ...share, calls: -1, cachedInputTokens: -3, usd: -0.5 },
        { ...share, upstreamProvider: 'HostC' },
      ],
    })
    assert.deepEqual(
      s.costs().map(row => row.upstream_provider),
      ['HostC'],
    )
    assert.equal(s.storage.recordLlmSpend('no-such-run', { shares: [share] }), undefined)
    s.storage.send(s.runId, On.Stop())
    assert.equal(s.storage.deleteRun(s.runId).deleted, true)
    assert.deepEqual(s.costs(), [])
  })

  test('the durable turn row names the upstream and the cost source', async t => {
    const s = await scan(
      t,
      () => served({ ...TOKENS, cost: 0.002, ...byok }, { provider: 'HostA' }),
      notFound,
    )
    const res = await s.ask()
    const sessionId = parseSessionId('s-byok-1')
    assert.ok(sessionId)
    const usage = readTurnUsage(turnUsageMetadata(res, 10))
    assert.ok(usage)
    const writer = createV9DurableTranscriptWriter({ directory: s.dir, sessionId })
    const row = { assetId: 'a', branchId: 'b', turn: 0, turnsExecuted: 1, entries: [] }
    writer.recordTurn({ ...row, text: res.text, usage })
    await writer.close()
    const session = readSessionDb(s.dir, sessionId)
    assert.ok(session.ok && session.value.kind === 'read')
    const stored = session.value.turns[0]?.usage
    near(stored?.costUsd, 0.042)
    assert.deepEqual(
      [stored?.upstreamProvider, stored?.costSource, stored?.cacheReadTokens],
      ['HostA', 'provider_reported', 400],
    )
    assert.equal(readTurnUsage({ usage: { ...usage, costSource: 'guessed' } }), undefined)
  })

  test('a sum of costs is as certain as its least certain part', () => {
    assert.equal(costSourceOfSum(undefined, 'provider_reported'), 'provider_reported')
    assert.equal(costSourceOfSum('token_rates', 'provider_reported'), 'token_rates')
    assert.equal(costSourceOfSum('token_rates', 'abort_delta_estimate'), 'abort_delta_estimate')
  })
})

test('a database of form 22 opens read-only as it is, and gains the costs on a writable open', async t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-byok-v22-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const first = new Store(dir, { autoRecover: false })
  const { runId } = await setupApprovedRun(first)
  first.recordLlmSpend(runId, { usd: 0.25, tokens: 10 })
  first.close()
  const old = new DatabaseSync(join(dir, 'kovo.sqlite'))
  old.exec('DROP TABLE run_llm_costs; PRAGMA user_version = 22')
  old.close()

  const readOnly = new Store(dir, { autoRecover: false, readOnly: true })
  assert.equal(readOnly.run(runId).spentUsd, 0.25)
  readOnly.close()

  const storage = new Store(dir, { autoRecover: false })
  t.after(() => storage.close())
  assert.deepEqual(storage.migrationReport.applied, [
    { version: 23, name: 'v23_run_llm_costs' },
    { version: 24, name: 'v24_parked_approvals_and_write_rules' },
  ])
  assert.equal(storage.run(runId).spentUsd, 0.25)
  assert.deepEqual(costRows(storage, runId), [], 'what an older Kovo never stored is not made up')
  storage.recordLlmSpend(runId, {
    usd: 0.5,
    shares: [
      {
        ...{ upstreamProvider: 'HostA', costSource: 'provider_reported' },
        ...{ calls: 1, cachedInputTokens: 7, usd: 0.5 },
      },
    ],
  })
  assert.deepEqual(costRows(storage, runId), [
    {
      ...{ upstream_provider: 'HostA', cost_source: 'provider_reported' },
      ...{ calls: 1, cached_input_tokens: 7, cost_usd: 0.5 },
    },
  ])
})

describe('the fleet dashboard reads the daily spend', () => {
  const script = join(import.meta.dirname, '../scripts/sync-fleet-velocity.mts')

  /** The spend section of the real script, run over `state` as the flywheel's state file. */
  async function spendOf(t: TestContext, state: unknown) {
    const home = mkdtempSync(join(tmpdir(), `kovo-fleet-${randomUUID().slice(0, 8)}-`))
    t.after(() => rmSync(home, { recursive: true, force: true }))
    const stateDir = join(home, 'state')
    mkdirSync(stateDir, { mode: 0o700 })
    writeFileSync(join(stateDir, 'recall-flywheel-state.json'), JSON.stringify(state))
    const { stdout } = await promisify(execFile)(process.execPath, [script, '--json'], {
      env: { PATH: process.env.PATH, HOME: home, KOVO_STATE_DIR: stateDir },
    })
    const { model } = JSON.parse(stdout) as {
      model: { flywheel: { value: { spend: { kind: string; value?: unknown } } } }
    }
    return model.flywheel.value.spend
  }
  const day = (offset: number): string =>
    new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10)

  test('today by UTC date, else the last recorded day; absent, empty and malformed are told apart', async t => {
    const today = day(0)
    const at = (utcDate: string, usd: number) => ({
      kind: 'measured',
      value: { utcDate, usd, capUsd: 100 },
    })
    const [now, zero, earlier, empty, absent, retired, badKey, badAmount] = await Promise.all([
      spendOf(t, { dailySpendUsd: { [day(-1)]: 9, [today]: 12.5, [day(1)]: 3 } }),
      spendOf(t, { dailySpendUsd: { [today]: 0 } }),
      spendOf(t, { dailySpendUsd: { [day(-1)]: 9, [day(-2)]: 4 } }),
      spendOf(t, { dailySpendUsd: {} }),
      spendOf(t, {}),
      spendOf(t, { spend: { utcDate: today, usd: 5 } }),
      spendOf(t, { dailySpendUsd: { yesterday: 1 } }),
      spendOf(t, { dailySpendUsd: { [today]: '12' } }),
    ])
    assert.deepEqual(now, at(today, 12.5))
    assert.deepEqual(zero, at(today, 0))
    assert.deepEqual(earlier, at(day(-1), 9))
    for (const none of [empty, absent, retired]) assert.deepEqual(none, { kind: 'not_measured' })
    for (const broken of [badKey, badAmount]) assert.equal(broken.kind, 'unreadable')
  })
})
