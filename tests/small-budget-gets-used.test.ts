/**
 * A small budget gets used, and is still never exceeded. What a call sets aside is the most it can cost, taken from the
 * provider's own count of the request it repeats; what is kept for judging is what judgings use. The provider here counts and
 * bills the dearest that the bound allows, so every call shows whether the money set aside for it was enough.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, test, type TestContext } from 'node:test'
import { DEFAULT_PROVIDER, newRun } from '../src/domain.ts'
import { VERCEL_GATEWAY_PRESETS } from '../scripts/configure-model-pool.ts'
import { createActionContext, type ActionContext } from '../src/server/app/action-context.ts'
import { projectsRpc } from '../src/server/app/rpc/projects.ts'
import { runsRpc } from '../src/server/app/rpc/runs.ts'
import type {
  CountedInput,
  JudgingConversation,
  LlmCallAsk,
} from '../src/server/core/ports/llm-spend.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { renderRootBrief } from '../src/server/engine/coding-swarm/coordinator-prompts.ts'
import { ROOT_SESSION_TOOLS } from '../src/server/engine/coding-swarm/root-session.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { SESSION_STATIC_HEAD } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import { CODING_SWARM_CHILD_TOOLS } from '../src/server/engine/coding-swarm/tool-surface.ts'
import type { LiveRunSessionClose } from '../src/server/engine/live-adapters.ts'
import {
  judgingAccount,
  mainPartMoney,
  runSpendMeter,
  type JudgingAccount,
} from '../src/server/engine/llm-spend-ledger.ts'
import { RECORDED_JUDGING_USE } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { judgingPricesOf } from '../src/server/orchestration/judging-money.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { runRunSession } from '../src/server/orchestration/run-session.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import { CallInput, mostInputTokens, wirePartsOf } from '../src/server/runtime/llm/counted-input.ts'
import type { Store } from '../src/server/store.ts'
import { driverOn, DUST_USD, profile, runWith } from './helpers/billing-provider.ts'
import { seedEnabledModelProfile } from './helpers/seed-model-profile.ts'
import { closeScan, stripped } from './helpers/close-scan.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { backendOf, CONVICTS, modelServer } from './helpers/post-loop-close.ts'
import { granted } from './helpers/unlimited-spend.ts'
import { isErr } from '../src/server/core/fx/result.ts'
import { sourceDirOf } from './helpers/source-repo.ts'

/** The prices and ceilings of the model scans run on. */
const FLASH = {
  ...{ inputCostPerMtok: 0.15, cachedInputCostPerMtok: 0.003, outputCostPerMtok: 0.6 },
  ...{ maxTokens: 16_384, contextWindow: 1_048_576 },
}
const flash = (over: Partial<ResolvedModelProfile> = {}) => profile({ ...FLASH, ...over })
/** Cache writes: the dearest an input token is billed at. */
const DEAREST_INPUT_USD = (FLASH.inputCostPerMtok * 1.25) / 1e6
const OUTPUT_USD = FLASH.outputCostPerMtok / 1e6

interface Item {
  readonly role?: string
  readonly content?: unknown
}
interface Request {
  readonly model: string
  readonly max_output_tokens: number
  readonly input: readonly Item[]
}
interface Billing {
  /** What the provider counts of one item; `null`: it reports no usage at all. */
  readonly tokensOf: ((item: Item, index: number, call: number) => number) | null
  readonly inputUsd: number
  readonly replyTokens: number
}

const bytesOf = (value: unknown): number => Buffer.byteLength(JSON.stringify(value))
/** Prose at four bytes a token, never served from a cache. */
const PROSE: Billing = {
  tokensOf: item => Math.ceil(bytesOf(item) / 4),
  ...{ inputUsd: DEAREST_INPUT_USD, replyTokens: 700 },
}
/** What came after the opening is dense, a token a byte, and every second upstream leaves out what the model had written. */
const DENSE: Billing = {
  tokensOf: (item, index, call) => {
    if (index < 2) return Math.ceil(bytesOf(item) / 4)
    const leftOut = item.role === 'assistant' && call % 2 === 1 ? DENSE.replyTokens : 0
    return bytesOf(item) - leftOut
  },
  ...{ inputUsd: DEAREST_INPUT_USD, replyTokens: 700 },
}

/** A provider that counts and bills by `billing`, and compares each bill with what the run had set aside for the call. */
function countingProvider(storage: Store, runId: string, billing: Billing) {
  const calls: { request: Request; bytes: number; heldUsd: number; inputTokens: number }[] = []
  const bill = { usd: 0, leastSpareUsd: Infinity }
  const fetchSeam: typeof fetch = async (_input, init) => {
    const body = String(init?.body)
    const request = JSON.parse(body) as Request
    const n = calls.length
    const { tokensOf, inputUsd } = billing
    const count = tokensOf ?? ((item: Item): number => bytesOf(item))
    const inputTokens = request.input.reduce((sum, item, i) => sum + count(item, i, n), 0)
    const outputTokens = Math.min(billing.replyTokens, request.max_output_tokens)
    const usd = inputTokens * inputUsd + outputTokens * OUTPUT_USD
    const { spentUsd, reservedUsd, budgetUsd } = storage.run(runId)
    assert.ok(spentUsd + reservedUsd <= budgetUsd + DUST_USD, 'spent plus set aside')
    const mostUsd = inputTokens * inputUsd + request.max_output_tokens * OUTPUT_USD
    bill.leastSpareUsd = Math.min(bill.leastSpareUsd, reservedUsd - mostUsd)
    bill.usd += usd
    calls.push({ request, bytes: Buffer.byteLength(body), heldUsd: reservedUsd, inputTokens })
    const text = { type: 'output_text', text: 'done', annotations: [] }
    const item = { type: 'message', id: `m${n}`, role: 'assistant', content: [text] }
    const cost = usd
    const usage = { input_tokens: inputTokens, output_tokens: outputTokens, cost }
    const response = { id: `r${n}`, status: 'completed', output: [item] }
    const events = [
      { type: 'response.output_item.added', output_index: 0, item: { ...item, content: [] } },
      { type: 'response.content_part.added', output_index: 0, item_id: item.id, part: text },
      { type: 'response.output_text.delta', output_index: 0, item_id: item.id, delta: 'done' },
      { type: 'response.output_item.done', output_index: 0, item },
      {
        type: 'response.completed',
        response: tokensOf === null ? response : { ...response, usage },
      },
    ]
    const sse = events.map(e => `event: ${e.type}\ndata: ${JSON.stringify(e)}\n\n`).join('')
    return new Response(sse, { headers: { 'content-type': 'text/event-stream' } })
  }
  return { bill, calls, seams: { fetch: fetchSeam } }
}

interface Said {
  readonly role: string
  readonly content: string
}
const opening = (chars = 30_000): Said[] => [
  { role: 'system', content: 'Verify the operation.' },
  { role: 'user', content: 'x'.repeat(chars) },
]
/** The reply of the turn before, as long as it was billed, and what its tools returned. */
const next = (n: number, replyChars = 700): Said[] => [
  { role: 'assistant', content: `${n} `.padEnd(replyChars, 'y') },
  { role: 'user', content: `${n} `.padEnd(3_000, 'z') },
]

type Say = ReturnType<typeof driverOn>['say']
/** One conversation, a turn longer each time, until its next turn is refused; a new one after `turns` of them. */
async function talk(say: Say, turns = 60): Promise<number> {
  for (let served = 0, said = opening(), n = 0; ; served += 1, n += 1) {
    if (n === turns) [said, n] = [opening(), 0]
    const end = await say(`root-${Math.floor(served / turns)}`, said)
    if (end !== 'served') {
      assert.equal(end, 'refused')
      return served
    }
    said.push(...next(served))
  }
}

const never = new AbortController().signal
const pricesOf = (judge: ResolvedModelProfile) => {
  const graph = { backend: backendOf(() => ''), profiles: [judge] }
  const prices = judgingPricesOf({ graph, turnSource: 'llm' } as never)
  assert.ok(prices)
  return prices
}
const totalOf = (storage: Store, runId: string): number => {
  const { spentUsd, reservedUsd } = storage.run(runId)
  return spentUsd + reservedUsd
}

describe('a long conversation spends the budget down to what is kept for judging', () => {
  for (const budgetUsd of [0.05, 0.15, 1, 10])
    for (const [name, billing] of [
      ['prose', PROSE],
      ['dense text, and upstreams that count differently', DENSE],
    ] as const)
      test(`$${budgetUsd}, ${name}`, async t => {
        const { storage, runId } = await runWith(t, budgetUsd)
        // The end depends on what is left, so a large budget starts near it.
        const before = Math.max(0, budgetUsd - 0.5)
        storage.recordLlmSpend(runId, { usd: before })
        const account = judgingAccount(storage, runId)
        const prices = pricesOf(flash())
        account.begin(prices)
        const { bill, calls, seams } = countingProvider(storage, runId, billing)
        const { say } = driverOn(storage, runId, seams, [flash()])
        const served = await talk(say)

        assert.ok(served > 0, 'the main part ran')
        assert.ok(bill.leastSpareUsd >= -DUST_USD, `short by $${-bill.leastSpareUsd}`)
        const run = storage.run(runId)
        assert.ok(Math.abs(run.spentUsd - before - bill.usd) < DUST_USD)
        const keptUsd = prices.recordedUsd.judge + prices.recordedUsd.check
        const leftUsd = budgetUsd - run.spentUsd - keptUsd
        const last = calls.at(-1)!
        assert.ok(leftUsd >= -DUST_USD, 'what is kept was left')
        // Unspent: less than one more call, whose input is the last one's and what came after it.
        const nextUsd = (last.inputTokens + 700 * served + 4_096 + 9_000) * DEAREST_INPUT_USD
        assert.ok(
          leftUsd < nextUsd + 700 * OUTPUT_USD,
          `$${leftUsd} unspent, a call is $${nextUsd}`,
        )
      })
})

describe('the provider’s count bounds the next call only where the next call repeats the counted one', () => {
  /** Two calls; how much was set aside for the input of the second, in tokens, and its bytes. */
  async function second(
    t: TestContext,
    { billing = PROSE, first = opening(), then = [...opening(), ...next(1)] },
    pool: readonly [ResolvedModelProfile, ResolvedModelProfile] = [flash(), flash()],
  ) {
    const { storage, runId } = await runWith(t, 1)
    const { bill, calls, seams } = countingProvider(storage, runId, billing)
    /** What the first call left set aside: all of it when nobody knows what it cost. */
    let leftHeldUsd = 0
    for (const [i, said] of [first, then].entries()) {
      leftHeldUsd = storage.run(runId).reservedUsd
      assert.equal(await driverOn(storage, runId, seams, [pool[i]!]).say('root', said), 'served')
    }
    assert.ok(bill.leastSpareUsd >= -DUST_USD)
    const [counted, call] = calls
    assert.ok(counted !== undefined && call !== undefined)
    const outputUsd = call.request.max_output_tokens * OUTPUT_USD
    const heldTokens = Math.round((call.heldUsd - leftHeldUsd - outputUsd) / DEAREST_INPUT_USD)
    return { heldTokens, bytes: call.bytes, counted: counted.inputTokens }
  }

  test('it does when the conversation only grew', async t => {
    const { heldTokens, bytes, counted } = await second(t, {})
    assert.ok(heldTokens > counted && heldTokens < counted + 4_000, `${heldTokens} of ${counted}`)
    assert.ok(heldTokens < bytes / 2)
  })

  test('not when an earlier message changed', async t => {
    const first = [...opening(), ...next(1)]
    const then = [...opening(), ...next(2), ...next(3)]
    const { heldTokens, bytes } = await second(t, { first, then })
    assert.equal(heldTokens, bytes)
  })

  test('not for a second model', async t => {
    const other = flash({ id: 'other', model: 'other-model' })
    const { heldTokens, bytes } = await second(t, {}, [flash(), other])
    assert.equal(heldTokens, bytes)
  })

  test('not when the provider reports no usage', async t => {
    const { heldTokens, bytes } = await second(t, { billing: { ...PROSE, tokensOf: null } })
    assert.equal(heldTokens, bytes)
  })

  test('not when the provider billed more than it counted', async t => {
    const { heldTokens, bytes } = await second(t, {
      billing: { ...PROSE, inputUsd: DEAREST_INPUT_USD * 1.01 },
    })
    assert.equal(heldTokens, bytes)
  })

  test('what an upstream may have left out of its count is set aside too', () => {
    const settings = flash()
    const partsOf = (input: readonly object[]) => {
      const payload = { model: 'm', input }
      return wirePartsOf(settings, payload, bytesOf(payload))
    }
    const user = (text: string) => ({ role: 'user', content: text })
    const thought = { type: 'reasoning', summary: [{ text: 'a'.repeat(400) }] }
    const asked = { type: 'function_call', call_id: 'c', name: 'bash', arguments: '{}' }
    const result = { type: 'function_call_output', call_id: 'c', output: 'ok' }
    const counted = new Map<string, CountedInput>()
    const requests = [[user('go')], [user('go'), thought, asked, result]]
    for (const [i, input] of requests.entries()) {
      const call = new CallInput(counted, partsOf(input))
      call.mostSent(partsOf(input))
      call.countedAs({ inputTokens: 10 + i, outputTokens: 90 })
    }
    const grown = [...requests[1]!, user('more')]
    const added = bytesOf(user('more')) + 1
    assert.equal(mostInputTokens(partsOf(grown), counted), 11 + 90 + added)
  })
})

describe('the last calls', () => {
  test('a call that no longer fits asks for as much output as the money pays for, and never for less than a reply needed', async t => {
    const { storage, runId } = await runWith(t, 0.05)
    const { calls, seams } = countingProvider(storage, runId, PROSE)
    const { say } = driverOn(storage, runId, seams, [flash()])
    await talk(say)
    const ceilings = calls.map(c => c.request.max_output_tokens)
    const lowered = ceilings.findIndex(n => n < FLASH.maxTokens)
    assert.ok(lowered > 0, ceilings.join())
    assert.ok(ceilings.slice(lowered).every(n => n < FLASH.maxTokens && n >= 700))
    const traces = storage
      .eventsAfter(runId, 0)
      .filter(e => e.kind === 'llm.output_ceiling_lowered')
    assert.deepEqual(
      traces.map(e => [e.detail['part'], e.detail['paidTokens']]),
      [['main', ceilings[lowered]]],
      'one trace, not one per call',
    )
  })

  test('a first call has no reply to go by: it is refused, as before', async t => {
    const { storage, runId } = await runWith(t, 0.01)
    const { calls, seams } = countingProvider(storage, runId, PROSE)
    assert.equal(await driverOn(storage, runId, seams, [flash()]).say('root', opening()), 'refused')
    assert.equal(calls.length, 0)
  })

  test('while a call under way may still make room, the full ceiling waits for it', async t => {
    const { storage, runId } = await runWith(t, 0.03)
    const meter = runSpendMeter(storage, runId, { part: 'main', turnsPerCall: 1 })
    const ask: LlmCallAsk = {
      purpose: 'worker',
      inputUsd: 0.001,
      outputTokens: 20_000,
      usdPerOutputToken: 1e-6,
    }
    const settled = {
      kind: 'known',
      ...{ usd: 0.0001, tokens: 100, outputTokens: 100 },
      origin: { upstreamProvider: null, costSource: 'provider_reported', cachedInputTokens: 0 },
    } as const
    granted(await meter.reserve(ask, never)).settle(settled)
    const underWay = granted(await meter.reserve(ask, never))
    const waiting = meter.reserve(ask, never)
    await new Promise(resolve => setTimeout(resolve, 20))
    underWay.settle(settled)
    assert.equal(granted(await waiting).outputTokens, 20_000)
  })
})

describe('what is kept for judging is what judgings use', () => {
  const CASE_BYTES = 34_000
  const judged = (caseId: string): JudgingConversation => ({ kind: 'judge', caseId })

  /** A judging as it goes in a run: it reads for a few turns, then its claims are checked. */
  async function judge(
    storage: Store,
    runId: string,
    account: JudgingAccount,
    caseId: string,
    isChecked: boolean,
  ): Promise<'judged' | 'not_paid' | 'refused'> {
    if ((await account.open(caseId, CASE_BYTES, 0, never)) !== 'paid') return 'not_paid'
    const { bill, seams } = countingProvider(storage, runId, PROSE)
    try {
      const conversations: readonly [JudgingConversation, number][] = [
        [judged(caseId), 6],
        ...(isChecked ? [[{ kind: 'check', checkId: `${caseId}-check` }, 1] as const] : []),
      ] as never
      for (const [conversation, turns] of conversations) {
        const { say } = driverOn(storage, runId, seams, [flash()], conversation)
        const said = opening(CASE_BYTES - 4_096)
        for (let n = 0; n < turns; n += 1) {
          if ((await say(`${caseId}-${conversation.kind}`, said)) !== 'served') return 'refused'
          said.push(...next(n))
        }
      }
      assert.ok(bill.usd > 0)
      return 'judged'
    } finally {
      account.ended(caseId)
    }
  }

  for (const [waiting, budgetUsd] of [
    [0, 0.15],
    [3, 0.15],
    [30, 1],
  ] as const)
    test(`${waiting} waiting cases at $${budgetUsd}: all are judged and checked after the main part took the rest`, async t => {
      const { storage, runId } = await runWith(t, budgetUsd)
      const account = judgingAccount(storage, runId)
      account.begin(pricesOf(flash()))
      const cases = Array.from({ length: waiting }, (_, i) => `case-${i}`)
      account.setWaiting(new Map(cases.map(id => [id, CASE_BYTES])))
      const main = countingProvider(storage, runId, PROSE)
      assert.ok((await talk(driverOn(storage, runId, main.seams, [flash()]).say)) > 3)
      for (const id of cases) assert.equal(await judge(storage, runId, account, id, true), 'judged')
      assert.ok(totalOf(storage, runId) <= budgetUsd + DUST_USD)
    })

  test('once judgings of the run ended, their own cost decides, checks apart', async t => {
    const { storage, runId } = await runWith(t, 1)
    const account = judgingAccount(storage, runId)
    const prices = pricesOf(flash())
    account.begin(prices)
    const main = runSpendMeter(storage, runId, { part: 'main', turnsPerCall: 0 })
    const ask = { purpose: 'worker', outputTokens: 0, usdPerOutputToken: 0 } as const
    /** The main part may take what is left but `wantUsd`, and not a hundredth of a cent more. */
    const isKept = async (wantUsd: number): Promise<void> => {
      const { budgetUsd, spentUsd, reservedUsd } = storage.run(runId)
      const leftUsd = budgetUsd - spentUsd - reservedUsd - wantUsd
      for (const [inputUsd, fits] of [
        [leftUsd - 0.0001, true],
        [leftUsd + 0.0001, false],
      ] as const) {
        // It would wait for an open case to give money back.
        const hold = await main
          .reserve({ ...ask, inputUsd }, AbortSignal.timeout(20))
          .then(granted)
          .catch(() => null)
        assert.equal(hold !== null, fits, `$${wantUsd} kept`)
        hold?.release()
      }
    }
    const { recordedUsd } = prices
    await isKept(recordedUsd.judge + recordedUsd.check)

    const charge = async (part: JudgingConversation, usd: number): Promise<void> => {
      const meter = runSpendMeter(storage, runId, { part, turnsPerCall: 1 })
      const hold = granted(await meter.reserve({ ...ask, inputUsd: usd }, never))
      hold.sent()
      hold.settle({
        ...{ kind: 'known', usd, tokens: 1, outputTokens: 1 },
        origin: { upstreamProvider: null, costSource: 'provider_reported', cachedInputTokens: 0 },
      })
    }
    for (const [caseId, usd] of [
      ['a', 0.03],
      ['b', 0.05],
    ] as const) {
      assert.equal(account.tryOpen(caseId, CASE_BYTES), true)
      await charge(judged(caseId), usd)
      account.ended(caseId)
    }
    await isKept(0.04 + recordedUsd.check)
    await charge({ kind: 'check', checkId: '1' }, 0.02)
    await isKept(0.04 + 0.02)
    // Two judgings needed one check, so each waiting case brings half of one.
    account.setWaiting(new Map([['c', CASE_BYTES]]))
    await isKept(0.04 + 0.02 + 0.04 + 0.01)
    // An open case needs what is left of its usual cost.
    assert.equal(account.tryOpen('c', CASE_BYTES), true)
    await charge(judged('c'), 0.02)
    await isKept(0.04 + 0.02 + 0.02 + 0.02 / 3)
  })

  test('a case found when the main part is over is judged, at $0.15', async t => {
    const s = await closeScan(t)
    const budgetUsd = 0.15
    s.storage.client.prepare('UPDATE runs SET budget_usd = ? WHERE id = ?').run(budgetUsd, s.runId)
    assert.ok(CONVICTS.kind === 'submitted')
    const verdict = CONVICTS.args as Record<string, unknown>
    const { profile: loopback, bodies } = await modelServer(t, [
      { text: '', calls: [{ name: 'submit_verdict', arguments: verdict }] },
    ])
    const judgeProfile = flash({ endpoint: loopback.endpoint, key: loopback.key })
    const graph = s.compose('ahead', undefined, {
      ...{ backend: backendOf(() => ''), profiles: [judgeProfile] },
    })
    const main = countingProvider(s.storage, s.runId, PROSE)
    const done: LiveRunSessionClose = {
      ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1, partialReport: true },
      ...{ runStatus: 'complete', threatModel: null, sweep: null },
    }
    await runRunSession(
      graph,
      s.storage.run(s.runId),
      {
        kind: 'llm',
        worker: { title: 'scan', objective: 'scan' },
        prepare: (_graph, run) => run,
        drive: async session => {
          await talk(driverOn(s.storage, s.runId, main.seams, [flash()]).say)
          s.seal(stripped())
          session.close(done)
        },
      },
      sourceDirOf(s.storage, s.runId),
    )
    assert.ok(main.bill.usd > 0.1, `the main part spent $${main.bill.usd} of $${budgetUsd}`)
    const end = s.storage.eventsAfter(s.runId, 0).find(e => e.kind === TIER2_JUDGED_EVENT.settled)
    assert.deepEqual(end?.detail['outcomes'], { judged: 1 })
    assert.equal(bodies.length, 1, 'the judging alone')
    assert.equal(s.storage.run(s.runId).status, 'complete')
    assert.ok(totalOf(s.storage, s.runId) <= budgetUsd + DUST_USD)
  })
})

describe('the Root plans with what the main part may still spend', () => {
  const NOW = 1_000_000
  /** A Root on the run's own row and meter; its workers never start for real. */
  function rootOn(storage: Store, runId: string, topology?: { explicitOverride: number }) {
    let active = 0
    const none = { authz: 0, nonAuthz: 0 }
    const host: RootOrchestrationHost = {
      ...emptySurfaceHost(),
      launch: () => void (active += 1),
      isRunning: () => false,
      stopWorker: () => 'not_running',
      activeChildren: () => active,
      uncollectedReports: () => 0,
      provesRun: () => none,
      confirmed: () => none,
      unresolvedTransportErrorProves: () => 0,
      repeatedRejectClasses: () => [],
      proveRejects: () => ({
        split: {
          policySealed: 0,
          notApplicable: 0,
          noRound: 0,
          hostUnarmed: 0,
          kernelOpen: 0,
          transient: 0,
        },
      }),
      forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
      authenticatedPersonaSends: () => [],
      personaExchanges: () => [],
      spendUsd: () => storage.run(runId).spentUsd,
      mainPartMoney: () => mainPartMoney(runId, storage.run(runId)),
      elapsedSec: () => 30,
      counter: () => undefined,
    }
    const { budgetUsd } = storage.run(runId)
    const root = new RootOrchestrator({
      cfg: {
        budgetUsd: budgetUsd > 0 ? budgetUsd : Number.POSITIVE_INFINITY,
        deadlineMs: NOW + 600_000,
        ...(topology ? { concurrencyTopology: topology } : {}),
      },
      board: new SwarmBoard(),
      host,
      rootId: 'root',
      hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
      leadPacket: () => null,
      now: () => NOW,
    })
    /** The text a control call answers; `finished` for an accepted finish. */
    const call = async (name: string, args: unknown): Promise<string> => {
      const fn = { name, arguments: JSON.stringify(args) }
      const end = await root.dispatch({ id: 'c', type: 'function', function: fn })
      return end.kind === 'output' ? end.text : end.kind
    }
    const spawn = () => call('spawn_worker', { duty: 'prover', area: 'src', brief: 'read' })
    return { root, call, spawn, active: () => active }
  }
  const leftOf = (storage: Store, runId: string): number => {
    const money = mainPartMoney(runId, storage.run(runId))
    assert.ok(money.kind === 'limited')
    return money.leftUsd
  }
  const waitingCases = (n: number) =>
    new Map(Array.from({ length: n }, (_, i) => [`case-${i}`, 4_096] as const))
  const callOf = (usd: number): LlmCallAsk => ({
    ...{ purpose: 'worker', inputUsd: usd, outputTokens: 0, usdPerOutputToken: 0 },
  })
  /** Set aside by calls under way. */
  const UNDER_WAY_USD = 0.05

  for (const [budgetUsd, waiting, wave, line] of [
    [0.15, 0, 0, '$0.07 (49%)'],
    [0.15, 10, 0, '$0.00 (0%)'],
    [1, 0, 6, '$0.92 (92%)'],
    [1, 10, 4, '$0.69 (69%)'],
    [10, 0, 66, '$9.92 (99%)'],
    [10, 10, 64, '$9.69 (97%)'],
  ] as const)
    // The line is read with $0.05 of calls under way, where the money pays for them.
    test(`$${budgetUsd}, ${waiting} cases waiting: the number, the opening wave and the line`, async t => {
      const { storage, runId } = await runWith(t, budgetUsd)
      const prices = pricesOf(flash())
      const account = judgingAccount(storage, runId)
      account.begin(prices)
      account.setWaiting(waitingCases(waiting))
      const { judge, check } = prices.recordedUsd
      const perCase = judge + check * RECORDED_JUDGING_USE.checksPerJudging
      const wantUsd = Math.max(0, budgetUsd - judge - check - waiting * perCase)
      const near = (usd: number): void =>
        assert.ok(
          Math.abs(leftOf(storage, runId) - usd) < DUST_USD,
          `${leftOf(storage, runId)}, ${usd}`,
        )
      near(wantUsd)
      assert.equal(rootOn(storage, runId).root.topology.maxChildren, wave)

      const meter = runSpendMeter(storage, runId, { part: 'main', turnsPerCall: 1 })
      const heldUsd = wantUsd > UNDER_WAY_USD ? UNDER_WAY_USD : 0
      const hold = await meter.reserve(callOf(heldUsd), never)
      assert.equal(!isErr(hold), wantUsd > 0, 'where the number is 0, no call is let go')
      near(wantUsd - heldUsd)
      const { root } = rootOn(storage, runId)
      assert.equal(root.topology.maxChildren, wave)
      assert.equal(root.hostFacts().split(' active_children=')[0], `left=${line} / 600s`)
      if (!isErr(hold)) hold.value.release()
      near(wantUsd)
    })

  test('without a budget the wave is what the host runs, whatever is spent or waits', async t => {
    const { storage, runId } = await runWith(t, 1)
    storage.client.prepare('UPDATE runs SET budget_usd = 0, spent_usd = 3 WHERE id = ?').run(runId)
    const account = judgingAccount(storage, runId)
    account.begin(pricesOf(flash()))
    account.setWaiting(waitingCases(10))
    const { root } = rootOn(storage, runId)
    assert.equal(root.topology.maxChildren, 128, '64 GiB free beside the running Root')
    assert.match(root.hostFacts(), /^left=unbounded \/ 600s /)
  })

  for (const [width, topology] of [
    ['scaled', undefined],
    ['fixed', { explicitOverride: 4 }],
  ] as const)
    test(`only the judging money left: no worker starts, and finish_scan ends the main part (${width} width)`, async t => {
      const { storage, runId } = await runWith(t, 1)
      judgingAccount(storage, runId).begin(pricesOf(flash()))
      const early = rootOn(storage, runId, topology)
      assert.match(await early.spawn(), /^spawned w1 /)
      storage.recordLlmSpend(runId, { usd: leftOf(storage, runId) + 0.001 })

      assert.equal(leftOf(storage, runId), 0)
      const meter = runSpendMeter(storage, runId, { part: 'main', turnsPerCall: 1 })
      const refused = await meter.reserve(callOf(0.0001), never)
      assert.ok(isErr(refused))
      assert.equal(refused.error.kind, 'over_budget')
      assert.match(refused.error.message, /kept back to judge/)
      assert.match(await early.spawn(), /spawn_worker refused: active_children=1 max_children=0$/)
      assert.match(early.root.hostFacts(), /^left=\$0\.00 \(0%\) \/ 600s /)
      const late = rootOn(storage, runId, topology)
      assert.match(await late.spawn(), /spawn_worker refused: active_children=0 max_children=0$/)
      assert.deepEqual([early.active(), late.active()], [1, 0])
      const end = await late.call('finish_scan', { disposition: 'budget', summary: 'spent' })
      assert.equal(end, 'finished')
    })
})

describe('a budget that is too small is named before the scan spends anything', () => {
  type Prices = readonly [number, number, number]
  const STANDARD: Prices = [
    DEFAULT_PROVIDER.inputCostPerMtok,
    DEFAULT_PROVIDER.cachedInputCostPerMtok,
    DEFAULT_PROVIDER.outputCostPerMtok,
  ]
  /** The dearest model Kovo itself knows a price of. */
  const dearest = VERCEL_GATEWAY_PRESETS.toSorted(
    (a, b) => a.outputCostPerMtok - b.outputCostPerMtok,
  ).at(-1)!
  const DEAREST: Prices = [
    dearest.inputCostPerMtok,
    dearest.cachedInputCostPerMtok,
    dearest.outputCostPerMtok,
  ]
  /** Well above $1 and well below $10, so that no edit of a prompt moves it past a budget. */
  const DEARER: Prices = [10, 1, 50]
  const BUDGETS_USD = [0.05, 0.15, 1, 10]

  const { maxTokens } = DEFAULT_PROVIDER
  /** The first requests as they are now: a fixed amount would be wrong after every edit of a prompt. */
  const firstRequestBytes = (content: readonly unknown[]): number => 4_096 + bytesOf(content)
  const ROOT_BYTES = firstRequestBytes([
    SESSION_STATIC_HEAD.root_solo,
    renderRootBrief({ target: '', maxChildren: 0, wireIndex: { path: '' } }),
    ROOT_SESSION_TOOLS,
  ])
  const WORKER_BYTES = firstRequestBytes([
    SESSION_STATIC_HEAD.child_prover,
    CODING_SWARM_CHILD_TOOLS,
  ])
  /** One judging and one check as recorded, then the first call of the Root and of each worker at its most; in whole cents. */
  const aboutOf = ([input, cached, output]: Prices, workers: number): string => {
    const { judge, check } = RECORDED_JUDGING_USE
    const keptMicroUsd = [judge, check].reduce(
      (sum, use) =>
        sum +
        use.uncachedInputTokens * input +
        use.cachedInputTokens * cached +
        use.outputTokens * output,
      0,
    )
    const callsMicroUsd =
      (ROOT_BYTES + workers * WORKER_BYTES) * input * 1.25 + (1 + workers) * maxTokens * output
    return `$${(Math.ceil((keptMicroUsd + callsMicroUsd) / 1e4) / 100).toFixed(2)}`
  }

  const CASES: readonly (readonly [
    model: string,
    prices: Prices | null,
    about: string | null,
    tooSmall: readonly number[],
  ])[] = [
    ['vendor/standard', STANDARD, aboutOf(STANDARD, 0), [0.05]],
    [dearest.model, DEAREST, aboutOf(DEAREST, 0), [0.05, 0.15]],
    ['vendor/dearer-than-any', DEARER, aboutOf(DEARER, 1), [0.05, 0.15, 1]],
    ['vendor/without-a-price', null, null, []],
    ['vendor/free', [0, 0, 0], null, []],
  ]

  test('$0.05, $0.15, $1 and $10 with the standard model, dear ones, and ones without a price', async t => {
    const { storage, runId } = await closeScan(t)
    const { projectId } = storage.run(runId)
    const execution = {}
    const ctx = createActionContext({
      store: () => storage,
      execution: () => execution as unknown as ReturnType<ActionContext['execution']>,
      vcs: { authStatus: () => ({ configured: false }) } as unknown as ActionContext['vcs'],
    })
    for (const [model, prices, about, tooSmall] of CASES) {
      storage.client.exec('UPDATE model_profiles SET enabled = 0')
      await seedEnabledModelProfile(storage, { name: model, model, prices, maxTokens })
      const warned: number[] = []
      for (const budgetUsd of BUDGETS_USD) {
        const input = newRun.parse({ requestId: randomUUID(), projectId, goal: 'g' })
        const { id, budgetWarning } = await runsRpc.createRun(ctx, { ...input, budgetUsd })
        assert.equal(storage.run(id).budgetUsd, budgetUsd, 'the run is there all the same')
        if (budgetWarning === null) continue
        warned.push(budgetUsd)
        assert.ok(budgetWarning.includes(`too small for ${model}`), budgetWarning)
        assert.ok(budgetWarning.includes(`needs about ${about} `), budgetWarning)
        assert.match(budgetWarning, /starts all the same if you want it/)
      }
      assert.deepEqual(warned, tooSmall, model)
      const { leastBudget } = projectsRpc.projectData(ctx, { projectId })
      assert.equal(leastBudget?.model ?? null, about === null ? null : model, 'for the form')
    }
  })
})
