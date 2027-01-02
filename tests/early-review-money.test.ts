/**
 * Money is kept for a case only while an early review of it exists or is being started: every way out of a review gives it
 * back once, and never the money of a later review of the same lead. Real session, `Store`, account and git intake; only the
 * reviewer is scripted.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { LlmCallAsk } from '../src/server/core/ports/llm-spend.ts'
import {
  mainPartMoney,
  openingMoneyOf,
  runSpendMeter,
} from '../src/server/engine/llm-spend-ledger.ts'
import { runProviderCircuit } from '../src/server/engine/run-provider-circuit.ts'
import { closeRunSession } from '../src/server/orchestration/run-session-close.ts'
import {
  createStreamingTier2Coordinator,
  TIER2_STREAM_FAULT_EVENT,
} from '../src/server/orchestration/streaming-tier2-coordinator.ts'
import type { AttorneyInvocation } from '../src/server/verify/policy-corroboration/attorney-runner.ts'
import { profile } from './helpers/billing-provider.ts'
import { ACQUITS, closeScan, onPath, REVOKE, stripped } from './helpers/close-scan.ts'
import { committedFinding } from './helpers/committed-finding.ts'
import { backendOf, CONVICTS, scripted } from './helpers/post-loop-close.ts'
import { ROTATE } from './helpers/review-lead-premise-fixture.ts'
import { granted } from './helpers/unlimited-spend.ts'

const DONE = {
  ...({ workerStatus: 'complete', workerOutcome: 'done', turnsUsed: 1 } as const),
  ...({ partialReport: true, runStatus: 'complete', threatModel: null, sweep: null } as const),
}
const DUST_USD = 1e-9

async function until(what: string, ready: () => boolean): Promise<void> {
  const deadline = performance.now() + 10_000
  while (!ready()) {
    assert.ok(performance.now() < deadline, `never happened: ${what}`)
    await new Promise(resolve => setTimeout(resolve, 5))
  }
}
const quiet = () => new Promise(resolve => setTimeout(resolve, 60))

/** A scan whose n-th review ends as `gateOf(n)` does; `bind` runs before the reviewer is there. */
async function scanning(t: TestContext, bind: () => void = () => undefined) {
  const s = await closeScan(t)
  const stop = new AbortController()
  const session = s.open('ahead', stop.signal, {
    backend: backendOf(() => ''),
    profiles: [profile()],
  })
  const asked: string[] = []
  const gates: PromiseWithResolvers<AttorneyInvocation>[] = []
  const gateOf = (nth: number) => (gates[nth] ??= Promise.withResolvers<AttorneyInvocation>())
  const reviewer = scripted(({ leadId }) => gateOf(asked.push(leadId) - 1).promise)
  const stream = createStreamingTier2Coordinator(session, () => {
    bind()
    return reviewer()
  })
  Object.defineProperty(session, 'tier2Stream', { value: stream })
  t.after(() => stream.dispose())
  stream.start()
  /** Kept for the cases alone, beside what is always kept for the next one to be found. */
  const keptForCases = (): number => {
    const row = s.storage.run(s.runId)
    const money = mainPartMoney(s.runId, row)
    assert.ok(money.kind === 'limited')
    const kept = row.budgetUsd - row.spentUsd - row.reservedUsd - money.leftUsd
    return Math.max(0, kept - openingMoneyOf(s.runId, 'priced-model').keptUsd)
  }
  const faults = () =>
    s.storage.eventsOfKinds(s.runId, [TIER2_STREAM_FAULT_EVENT]).map(e => e.detail['step'])
  const confirm = (path: string): void => {
    session.findingSink.confirm(committedFinding({ path, exchangeIds: ['elsewhere'] }))
    stream.onConfirmedOperation() // the session tells its own coordinator alone
  }
  const close = () =>
    closeRunSession(
      session,
      DONE,
      () => undefined,
      null,
      (_s, reviewed, parent, released) => stream.drainAndFinalize(reviewed, parent, released),
    )
  return { s, session, stream, stop, asked, gateOf, keptForCases, faults, confirm, close }
}

const isNothing = (usd: number, why: string): void => assert.ok(usd < DUST_USD, `${why}: $${usd}`)

describe('a reviewer that could not be started', () => {
  /** The bind throws once, as it does when the disk is full or git fails. */
  const failedOnce = async (t: TestContext) => {
    let binds = 0
    const run = await scanning(t, () => {
      binds += 1
      if (binds === 1) throw new Error('ENOSPC: no space left on device')
    })
    run.s.seal(stripped())
    await until('the start fails', () => run.faults().length === 1)
    await quiet()
    return { ...run, binds: () => binds }
  }

  test('leaves no call of the main part waiting for its money', async t => {
    const run = await failedOnce(t)
    const { storage, runId } = run.s
    // Room for this call beside the money of the next case, but not beside one more review.
    const { budgetUsd } = storage.run(runId)
    const inputUsd = budgetUsd - openingMoneyOf(runId, 'priced-model').keptUsd - 0.0001
    const meter = runSpendMeter(storage, runId, { part: 'main', turnsPerCall: 0 })
    const ask: LlmCallAsk = { purpose: 'worker', inputUsd, outputTokens: 0, usdPerOutputToken: 0 }
    const end = await meter.reserve(ask, AbortSignal.timeout(500)).then(
      reserved => (granted(reserved).release(), 'served'),
      (error: unknown) => (error instanceof Error ? error.name : 'unknown'),
    )
    assert.equal(end, 'served')
    assert.deepEqual([run.asked.length, run.faults()], [0, ['review_open_leads']])
  })

  test('is asked for again by the pass of the next seal, which argues both cases', async t => {
    const run = await failedOnce(t)
    assert.equal(run.binds(), 1, 'nothing asks again by itself')
    run.s.seal(onPath(stripped(), REVOKE))
    await until('both are argued', () => run.asked.length === 2)
    assert.equal(run.binds(), 2)
    assert.ok(run.keptForCases() > DUST_USD)
    for (const nth of [0, 1]) run.gateOf(nth).resolve(ACQUITS)
    await until('the money is back', () => run.keptForCases() < DUST_USD)
  })
})

describe('every way out of a review gives its money back', () => {
  type Scanning = Awaited<ReturnType<typeof scanning>>
  const ways: Readonly<Record<string, (run: Scanning) => unknown>> = {
    'it acquits': run => run.gateOf(0).resolve(ACQUITS),
    'it convicts': run => run.gateOf(0).resolve(CONVICTS),
    'it gives no verdict': run => run.gateOf(0).resolve({ kind: 'no_verdict', detail: 'scripted' }),
    'it throws': run => run.gateOf(0).reject(new Error('the reviewer broke')),
    'Tier 1 confirms the operation': run => run.confirm(ROTATE),
    'the operator stops the run': run => run.stop.abort(new Error('operator stop')),
    'the stream is disposed': run => run.stream.dispose(),
  }
  for (const [name, leave] of Object.entries(ways))
    test(name, async t => {
      const run = await scanning(t)
      run.s.seal(stripped())
      await until('it is argued', () => run.asked.length === 1)
      assert.ok(run.keptForCases() > DUST_USD, 'kept while it runs')
      leave(run)
      await until('the money is back', () => run.keptForCases() < DUST_USD)
      await quiet()
      isNothing(run.keptForCases(), 'and it stays back')
      assert.equal(run.asked.length, 1)
    })

  test('the account refuses: no reviewer is asked for, and the case waits', async t => {
    let binds = 0
    const run = await scanning(t, () => void (binds += 1))
    run.s.storage.client
      .prepare('UPDATE runs SET spent_usd = budget_usd WHERE id = ?')
      .run(run.s.runId)
    run.s.seal(stripped())
    await until('it is found', () => openingMoneyOf(run.s.runId, 'priced-model').hasCases)
    await quiet()
    assert.deepEqual([binds, run.asked.length, run.faults()], [0, 0, []])
  })

  test('the operation is confirmed while the review still waits for its turn', async t => {
    const run = await scanning(t)
    run.s.seal(stripped())
    await until('the first is argued', () => run.asked.length === 1)
    const one = run.keptForCases()
    // A strained provider: no second conversation opens before the first one ended.
    runProviderCircuit(run.s.runId).recordFailure('p', { kind: 'stream_drop' } as never)
    run.s.seal(onPath(stripped(), REVOKE))
    await until('the second is paid', () => run.keptForCases() > one * 1.5)
    await quiet()
    assert.equal(run.asked.length, 1, 'it waits')
    run.confirm(REVOKE)
    await quiet()
    assert.ok(run.keptForCases() < one * 1.5, 'only the first is still kept for')
    run.gateOf(0).resolve(ACQUITS)
    await until('the money is back', () => run.keptForCases() < DUST_USD)
    assert.equal(run.asked.length, 1)
  })
})

test('the late end of a cut review leaves the money of the review that replaced it', async t => {
  const run = await scanning(t)
  run.s.seal(stripped())
  await until('it is argued', () => run.asked.length === 1)
  const [leadId] = run.asked
  // The operator asks for a fresh review, so the close cuts the one under way and argues the lead anew.
  run.s.storage.setVerificationLeadDisposition(run.s.runId, leadId!, 'reverify_requested')
  const closed = run.close()
  await until('the close argues it', () => run.asked.length === 2)
  await quiet()
  assert.deepEqual(run.asked, [leadId, leadId])
  const kept = run.keptForCases()
  run.gateOf(1).resolve(ACQUITS)
  await closed
  assert.ok(kept > DUST_USD, 'the money of the second review, while it was under way')
  isNothing(run.keptForCases(), 'the run judges no more')
})
