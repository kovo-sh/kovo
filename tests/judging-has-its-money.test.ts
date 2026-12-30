/**
 * The main part of a scan leaves the money that judging its findings needs, and no call is served dearer than the price it
 * was set aside at. The provider keeps its own bill; the run, its store, its ledger and its close are the real ones.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { createSafetyJudgeLlmCall } from '../src/server/boundary/transport/approval-judge-llm.ts'
import {
  judgingAccount,
  runSpendMeter,
  type JudgingAccount,
} from '../src/server/engine/llm-spend-ledger.ts'
import type { LlmCallAsk } from '../src/server/core/ports/llm-spend.ts'
import type { LiveRunSessionClose } from '../src/server/engine/live-adapters.ts'
import { RECORDED_JUDGING_USE } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { judgingPricesOf, judgingRequestBytes } from '../src/server/orchestration/judging-money.ts'
import { TIER2_JUDGED_EVENT } from '../src/server/orchestration/run-session-judged.ts'
import { runRunSession } from '../src/server/orchestration/run-session.ts'
import type { ResolvedModelProfile } from '../src/server/runtime/llm/model-settings.ts'
import type { Store } from '../src/server/store.ts'
import {
  kisFactOf,
  type KernelInputSnapshotV1,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  billingProvider,
  driverOn,
  DUST_USD,
  profile,
  runWith,
} from './helpers/billing-provider.ts'
import { ACQUITS, closeScan, onPath, stripped } from './helpers/close-scan.ts'
import {
  backendOf,
  close,
  modelServer,
  scripted,
  served,
  type Scan,
} from './helpers/post-loop-close.ts'
import { kx, ROTATE } from './helpers/review-lead-premise-fixture.ts'

const backend = backendOf(() => '')
const pricesOf = (judge: ResolvedModelProfile) => {
  const graph = { backend, profiles: [judge] }
  const prices = judgingPricesOf({ graph, turnSource: 'llm' } as never)
  assert.ok(prices)
  return prices
}
const never = new AbortController().signal
/** A call whose input alone costs `usd`: no lower output ceiling makes it cheaper. */
const costing = (usd: number): LlmCallAsk => ({
  ...{ purpose: 'worker', inputUsd: usd, outputTokens: 0, usdPerOutputToken: 0 },
})

/** Calls of the main part, large ones and then small ones, until not even a small one is let go. */
async function spendAll(turn: ReturnType<typeof driverOn>['turn']): Promise<number> {
  let served = 0
  for (const chars of [60_000, 1_000]) while ((await turn('root', chars)) === 'served') served += 1
  return served
}

const leftOf = (storage: Store, runId: string): number => {
  const { budgetUsd, spentUsd, reservedUsd } = storage.run(runId)
  return budgetUsd - spentUsd - reservedUsd
}

describe('the budget ends in the main part', () => {
  const CASE_BYTES = 34_000
  const TURNS = 8

  /** One judging as it goes in a run: it reads, so every call is larger than the one before. */
  async function judge(
    account: JudgingAccount,
    turn: ReturnType<typeof driverOn>['turn'],
    caseId: string,
    rank: number,
  ): Promise<boolean> {
    if ((await account.open(caseId, CASE_BYTES, rank, never)) !== 'paid') return false
    try {
      for (let n = 0; n < TURNS; n += 1)
        if ((await turn(caseId, CASE_BYTES - 4_096 + n * 6_000)) !== 'served') return false
      return true
    } finally {
      account.ended(caseId)
    }
  }

  for (const waiting of [0, 1, 3, 30])
    test(`with ${waiting} waiting cases, every one of them is judged to its end`, async t => {
      // Thirty judgings as recorded runs had them cost $9 at this model's prices.
      const budgetUsd = waiting === 30 ? 15 : 5
      const { storage, runId } = await runWith(t, budgetUsd)
      const account = judgingAccount(storage, runId)
      account.begin(pricesOf(profile()))
      const cases = Array.from({ length: waiting }, (_, i) => `case-${i}`)
      account.setWaiting(new Map(cases.map(id => [id, CASE_BYTES])))

      const scan = billingProvider(() => ({ kind: 'served' }))
      const main = driverOn(storage, runId, scan.seams)
      assert.ok((await spendAll(main.turn)) > 5, 'the main part did run')
      assert.equal(storage.run(runId).status, 'running', 'the budget did not pause the run')

      // A real reply costs a small part of its ceiling (a token is some four bytes, and few replies fill the output).
      const judged = billingProvider(() => ({ kind: 'served', shareOfMost: 0.05 }))
      const { turn } = driverOn(storage, runId, judged.seams, [profile()], 'judging')
      const ends = await Promise.all(cases.map((id, rank) => judge(account, turn, id, rank)))
      assert.deepEqual(
        ends,
        cases.map(() => true),
      )
      assert.equal(judged.bill.calls, waiting * TURNS)
      const billed = scan.bill.usd + judged.bill.usd
      assert.ok(billed <= budgetUsd + DUST_USD, `billed $${billed}`)
      const run = storage.run(runId)
      assert.ok(Math.abs(run.judgingUsd - judged.bill.usd) < DUST_USD, 'judging is told apart')
      assert.ok(Math.abs(run.spentUsd - billed) < DUST_USD)
    })

  test('what is kept grows with the cases, and nothing is kept once the run judges no more', async t => {
    const { storage, runId } = await runWith(t, 15)
    const account = judgingAccount(storage, runId)
    const main = runSpendMeter(storage, runId, { part: 'main', turnsPerCall: 0 })
    /** The largest call the main part may still make, to a tenth of a cent. */
    const mostForMain = async (): Promise<number> => {
      for (let usd = leftOf(storage, runId); usd > 0; usd -= 0.001) {
        const hold = await main.reserve(costing(usd), never).catch(() => null)
        if (hold === null) continue
        hold.release()
        return usd
      }
      return 0
    }
    const prices = pricesOf(profile())
    const { judge, check } = prices.recordedUsd
    const call = judge + check * RECORDED_JUDGING_USE.checksPerJudging
    const near = (got: number, want: number): void =>
      assert.ok(Math.abs(got - want) < 0.0021, `${got}, ${want}`)
    near(await mostForMain(), 15)
    account.begin(prices)
    near(15 - (await mostForMain()), judge + check)
    const sizes = (n: number) => new Map(Array.from({ length: n }, (_, i) => [`c${i}`, CASE_BYTES]))
    account.setWaiting(sizes(3))
    const three = await mostForMain()
    account.setWaiting(sizes(30))
    near(three - (await mostForMain()), 27 * call)
    account.stop()
    near(await mostForMain(), 15)
  })

  test('a call of the main part waits for a judging under way, which gives back what it did not need', async t => {
    const { storage, runId } = await runWith(t, 1.25)
    const account = judgingAccount(storage, runId)
    account.begin(pricesOf(profile()))
    const sizes = [1, 2, 3].map(i => [`c${i}`, CASE_BYTES] as const)
    account.setWaiting(new Map(sizes))
    for (const [id, bytes] of sizes) assert.equal(account.tryOpen(id, bytes), true)
    const { bill, seams } = billingProvider(() => ({ kind: 'served' }))
    const { turn } = driverOn(storage, runId, seams)
    const end = turn('root', 60_000)
    await new Promise(resolve => setTimeout(resolve, 50))
    assert.equal(bill.calls, 0, 'the money is the cases’')
    for (const [id] of sizes) account.ended(id)
    assert.equal(await end, 'served')
  })

  test('it also waits while found cases are being opened, and never once that is over', async t => {
    const { storage, runId } = await runWith(t, 1.25)
    const account = judgingAccount(storage, runId)
    account.begin(pricesOf(profile()))
    const { seams } = billingProvider(() => ({ kind: 'served' }))
    const { turn } = driverOn(storage, runId, seams)
    const waiting = new Map([1, 2, 3].map(i => [`c${i}`, CASE_BYTES]))
    account.setOpening(true)
    account.setWaiting(waiting)
    let ended = false
    const first = turn('root', 60_000).finally(() => (ended = true))
    await new Promise(resolve => setTimeout(resolve, 50))
    assert.equal(ended, false, 'they are about to give money back')
    account.setWaiting(new Map())
    assert.equal(await first, 'served')
    account.setWaiting(waiting)
    const second = turn('root', 60_000)
    account.setOpening(false)
    assert.equal(await second, 'refused', 'no judging was opened, so only their money is left')
  })
})

/** A rejected attempt whose probe only read the object: less serious than one that changed it. */
const readOnly = (path: string): KernelInputSnapshotV1 => {
  const s = stripped()
  const hit = (id: string, seq: number, who: string | null, status: number) => {
    const body = status === 200 ? { keys: [{ id: 'k1', label: 'label' }] } : { error: 'forbidden' }
    return kisFactOf(kx(id, seq, 'GET', path, who, status, body))
  }
  const facts = [
    ...s.facts.filter(f => f.path !== ROTATE),
    ...[hit('prb', 5, 'member_a', 200), hit('owner_rotate', 3, 'owner_a', 200)],
    ...[hit('denied', 6, null, 401), hit('peer_rotate', 8, 'editor_a', 403)],
  ]
  return { ...s, facts } as KernelInputSnapshotV1
}
/** `n` route names no template folds into one. */
const names = (prefix: string, n: number): string[] =>
  Array.from(
    { length: n },
    (_, i) => `${prefix}${String.fromCharCode(97 + (i % 26))}${i > 25 ? 'x' : ''}`,
  )

const DONE: LiveRunSessionClose = {
  ...{ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1, partialReport: true },
  ...{ runStatus: 'complete', threatModel: null, sweep: null },
}
const setBudget = (s: Scan, usd: number): void =>
  void s.storage.client.prepare('UPDATE runs SET budget_usd = ? WHERE id = ?').run(usd, s.runId)
const eventsOf = (s: Scan, kind: string) =>
  s.storage.eventsAfter(s.runId, 0).filter(e => e.kind === kind)
const reportOf = (s: Scan) => {
  const [report] = s.storage.runDetail(s.runId).reports
  assert.ok(report)
  return report.body
}

/** The bytes of the request that judges one case of a changed state, as the real pass briefs it. */
async function briefedBytes(t: TestContext): Promise<number> {
  const s = await closeScan(t)
  s.seal(onPath(stripped(), '/api/orgs/org-a/api-keys/writea'))
  const sizes: number[] = []
  const reviewer = scripted(async brief => {
    sizes.push(judgingRequestBytes(brief))
    return ACQUITS
  })
  await close(s, reviewer)
  const [bytes, ...others] = sizes
  assert.ok(bytes !== undefined && others.length === 0, `one case: ${sizes.length}`)
  return bytes
}

describe('a whole scan', () => {
  for (const found of [0, 3, 30])
    test(`${found} cases found on the way: the main part takes the rest, all are judged, the run is complete`, async t => {
      const s = await closeScan(t)
      setBudget(s, 3)
      const args = (ACQUITS as { args: Record<string, unknown> }).args
      const reply = { text: '', calls: [{ name: 'submit_verdict', arguments: args }] }
      const { profile: loopback, bodies } = await modelServer(t, [reply])
      const judge = profile({ endpoint: loopback.endpoint, key: loopback.key })
      const { bill, seams } = billingProvider(() => ({ kind: 'served' }))
      const graph = s.compose('ahead', undefined, { backend, profiles: [judge] })
      await runRunSession(graph, s.storage.run(s.runId), {
        kind: 'llm',
        worker: { title: 'scan', objective: 'scan' },
        prepare: (_graph, run) => run,
        drive: async session => {
          const main = driverOn(s.storage, s.runId, seams)
          assert.equal(await main.turn('root', 60_000), 'served')
          for (const name of names('op', found))
            s.seal(onPath(stripped(), `/api/orgs/org-a/api-keys/${name}`))
          // Long enough for the review pass to see them: the main part must not outrun it to its end. A pass keeps the
          // money of every case it saw before it asks the model about the first one.
          if (found > 0)
            while (s.leads().length < found || bodies.length === 0)
              await new Promise(resolve => setTimeout(resolve, 5))
          await spendAll(main.turn)
          session.close(DONE)
        },
      })
      const run = s.storage.run(s.runId)
      assert.equal(run.status, 'complete')
      assert.ok(run.spentUsd + run.reservedUsd <= 3 + DUST_USD)
      assert.ok(bill.usd > 1.5, `the main part spent $${bill.usd}`)
      assert.equal(s.abstained().length, found, 'every case has its answer')
      assert.deepEqual(eventsOf(s, 'run.judging_short_of_money'), [])
      const { metrics } = reportOf(s)
      assert.equal(metrics?.judgingUsd! > 0, found > 0)
      assert.ok(Math.abs(metrics!.spentUsd - metrics!.judgingUsd! - bill.usd) < 1e-3)
    })

  test('a budget too small for all: the most serious are judged first, and the report counts the rest', async t => {
    const s = await closeScan(t)
    for (const name of names('read', 20)) s.seal(readOnly(`/api/orgs/org-a/${name}`))
    for (const name of names('write', 10))
      s.seal(onPath(stripped(), `/api/orgs/org-a/api-keys/${name}`))
    const session = s.open('ahead', undefined, { backend, profiles: [profile()] })
    const prices = pricesOf(profile())
    const COST_USD = 0.05
    const needUsd = (bytes: number): number =>
      Math.max(
        prices.recordedUsd.judge,
        prices.callUsd(bytes, RECORDED_JUDGING_USE.judge.longestReplyTokens, null),
      )
    const sized = await briefedBytes(t)
    assert.ok(sized > prices.emptyRequestBytes, `a case is ${sized} bytes`)
    const judged: string[] = []
    let largest = 0
    const reviewer = scripted(async brief => {
      const bytes = judgingRequestBytes(brief)
      largest = Math.max(largest, bytes)
      const meter = runSpendMeter(s.storage, s.runId, { part: 'judging', turnsPerCall: 1 })
      const hold = await meter.reserve(costing(needUsd(bytes)), never)
      hold.sent()
      hold.settle({ kind: 'known', usd: COST_USD, tokens: 1, outputTokens: 0 })
      judged.push(s.leads().find(l => l.id === brief.leadId)!.method)
      return ACQUITS
    })
    // Enough to start a case for as long as less than twelve and a half were charged.
    setBudget(s, needUsd(sized) + prices.recordedUsd.check + 12.5 * COST_USD)
    await close(s, reviewer, { session })

    const above = needUsd(largest) - needUsd(sized)
    assert.ok(above < COST_USD / 2, `the budget was sized for ${sized} bytes, a case is ${largest}`)
    assert.ok(judged.length >= 10 && judged.length < 30, `${judged.length} judged`)
    assert.deepEqual(judged.slice(0, 10), Array(10).fill('POST'), 'what changed state goes first')
    const notJudged = 30 - judged.length
    const [settled] = eventsOf(s, TIER2_JUDGED_EVENT.settled)
    assert.deepEqual([settled?.detail['notPaid'], settled?.detail['faulted']], [notJudged, 0])
    const { last } = await served(s)
    const unpaid = last.leads.filter(l => l.result.kind === 'failed_budget')
    assert.equal(unpaid.length, notJudged, 'the timeline names the reason')
    const run = s.storage.run(s.runId)
    assert.equal(run.status, 'complete')
    assert.ok(run.spentUsd + run.reservedUsd <= run.budgetUsd + DUST_USD)
    assert.ok(Math.abs(run.judgingUsd - judged.length * COST_USD) < DUST_USD)
    assert.ok(
      reportOf(s).gaps.some(gap => gap.includes(`could not pay to judge ${notJudged} of 30`)),
      reportOf(s).gaps.join('\n'),
    )
  })
})

describe('a call is never served dearer than it was set aside at', () => {
  const ROUTED = { endpoint: 'https://openrouter.ai/api/v1', model: 'vendor/priced-model' }
  type Cap = { readonly prompt: number; readonly completion: number }

  /** OpenRouter with one upstream at `factor` times the profile's price, which it does not offer above the cap of a call. */
  async function router(t: TestContext, budgetUsd: number) {
    const run = await runWith(t, budgetUsd)
    const at = { factor: 1, lookups: 0, isListReadable: true, refusal: 404 }
    const { bill, seams } = billingProvider(
      () => ({ kind: 'served' }),
      () => at.factor,
    )
    const caps: Cap[] = []
    const fetchSeam: typeof fetch = async (input, init) => {
      if (String(input).endsWith('/endpoints')) {
        at.lookups += 1
        if (!at.isListReadable) return Response.json({}, { status: 500 })
        const prompt = String((1.25 * at.factor) / 1e6)
        const completion = String((10 * at.factor) / 1e6)
        return Response.json({ data: { endpoints: [{ pricing: { prompt, completion } }] } })
      }
      const { provider } = JSON.parse(String(init?.body)) as { provider: { max_price: Cap } }
      const cap = provider.max_price
      caps.push(cap)
      if (cap.prompt < 1.25 * at.factor || cap.completion < 10 * at.factor)
        return Response.json({ error: { code: at.refusal, message: 'x' } }, { status: at.refusal })
      return seams.fetch(input, init)
    }
    const { turn } = driverOn(run.storage, run.runId, { fetch: fetchSeam }, [profile(ROUTED)])
    return { ...run, at, bill, caps, turn, fetch: fetchSeam }
  }

  test('a price that rises in the middle is looked up once more, set aside anew, and paid', async t => {
    const r = await router(t, 1)
    assert.equal(await r.turn('a'), 'served')
    r.at.factor = 3
    for (const refusal of [404, 503]) {
      r.at.refusal = refusal
      assert.equal(await r.turn('b'), 'served')
      r.at.factor += 1
    }
    assert.equal(r.at.lookups, 3, 'at the first call, and once per rise')
    assert.deepEqual(
      r.caps.map(c => c.completion),
      [10, 10, 30, 30, 40],
    )
    const run = r.storage.run(r.runId)
    assert.ok(Math.abs(run.spentUsd - r.bill.usd) < DUST_USD && run.reservedUsd < DUST_USD)
  })

  test('a call through the provider pool (the safety judge) follows a risen price the same way', async t => {
    const r = await router(t, 1)
    assert.equal(await r.turn('a'), 'served')
    r.at.factor = 3
    const spend = runSpendMeter(r.storage, r.runId, { part: 'main', turnsPerCall: 0 })
    const judge = createSafetyJudgeLlmCall([profile(ROUTED)], {
      ...{ runId: r.runId, signal: undefined, spend, fetch: r.fetch },
    })
    assert.match(String(await judge({ systemPrompt: 'Judge.', userPrompt: 'A request.' })), /done/)
    assert.deepEqual(
      r.caps.map(c => c.completion),
      [10, 10, 30],
    )
    assert.ok(Math.abs(r.storage.run(r.runId).spentUsd - r.bill.usd) < DUST_USD)
  })

  test('risen past what is left, the call ends like any that does not fit: nothing more is sent', async t => {
    const r = await router(t, 0.1)
    assert.equal(await r.turn('a'), 'served')
    const billed = r.bill.usd
    r.at.factor = 20
    assert.equal(await r.turn('b'), 'refused')
    assert.deepEqual([r.caps.length, r.at.lookups, r.bill.usd], [2, 2, billed])
    assert.ok(r.storage.run(r.runId).reservedUsd < DUST_USD, 'nothing stays set aside')
    r.at.factor = 1
    assert.equal(await r.turn('c'), 'refused', 'the run now knows the price')
  })

  test('a refusal for another reason is looked up once and stays a provider failure', async t => {
    const r = await router(t, 1)
    const refusing = billingProvider(() => ({ kind: 'http_error' }))
    let lookups = 0
    let sent = 0
    const down: typeof fetch = async (input, init) => {
      if (String(input).endsWith('/endpoints')) {
        lookups += 1
        const pricing = { prompt: '0.00000125', completion: '0.00001' }
        return Response.json({ data: { endpoints: [{ pricing }] } })
      }
      sent += 1
      await refusing.seams.fetch(input, init)
      return Response.json({ error: { message: 'no such model' } }, { status: 404 })
    }
    const { turn } = driverOn(r.storage, r.runId, { fetch: down }, [profile(ROUTED)])
    assert.equal(await turn('a'), 'failed')
    assert.deepEqual([lookups, sent], [2, 1])
  })

  test('while the price list cannot be read, the profile’s own price is the cap; it is asked again, and the report says so', async t => {
    const r = await router(t, 1)
    r.at.isListReadable = false
    assert.equal(await r.turn('a'), 'served')
    assert.equal(await r.turn('b'), 'served')
    assert.equal(r.at.lookups, 2, 'a failed look-up is not kept')
    assert.deepEqual(r.caps, Array(2).fill({ prompt: 1.25, completion: 10 }))
    r.at.isListReadable = true
    r.at.factor = 2
    assert.equal(await r.turn('c'), 'served')
    assert.equal(await r.turn('d'), 'served')
    assert.equal(r.at.lookups, 3, 'one that worked is kept')
    assert.deepEqual(r.caps.at(-1), { prompt: 2.5, completion: 20 })
    const traces = r.storage
      .eventsAfter(r.runId, 0)
      .filter(e => e.kind === 'llm.price_lookup_failed')
    assert.deepEqual(
      traces.map(e => e.detail),
      [{ model: ROUTED.model, why: 'HTTP 500' }],
    )
    r.storage.writeReport(r.storage.run(r.runId), true)
    const [report] = r.storage.runDetail(r.runId).reports
    assert.ok(report?.body.gaps.some(gap => gap.includes('prices for vendor/priced-model')))
  })

  test('the cap is the listed price itself, not a hair below it', async t => {
    const r = await router(t, 5)
    for (const factor of [0.0123, 0.07, 1.1, 1.7, 2.3, 4.9]) {
      const other = await router(t, 5)
      other.at.factor = factor
      assert.equal(await other.turn('a'), 'served', `at ${factor}`)
    }
    assert.equal(r.caps.length, 0)
  })

  test('another provider never gets the field, nor does a call no run pays for', async t => {
    const { storage, runId } = await runWith(t, 1)
    const { seams } = billingProvider(() => ({ kind: 'served' }))
    const bodies: Record<string, unknown>[] = []
    const seen: typeof fetch = async (input, init) => {
      bodies.push(JSON.parse(String(init?.body)))
      return seams.fetch(input, init)
    }
    assert.equal(await driverOn(storage, runId, { fetch: seen }).turn('a'), 'served')
    assert.equal(bodies.length, 1)
    assert.equal('provider' in bodies[0]!, false)
  })
})
