// @kernel
/**
 * KERNEL-AUDIT-WIDE U-02: an `economic_conservation` window is ordered by the run-wide host order the live egress stamps
 * (`OriginDispatch.landed`), so loopback hops that share one millisecond still order. A setup write sent before the
 * baseline read stays an action and the window is refused, also when it landed first: its 200 does not prove that the
 * baseline read already shows its effect.
 *
 * The loopback cases run the product's own path with no internal mock: `createV9BrokerTransport` -> `RequestBroker` ->
 * dispatch ledger -> `HostFactLog` -> `toOracleRecord` -> verdict. Only the wall clock is held, so every hop of a case
 * takes 0 ms on any machine.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import { createV9BrokerTransport } from '../src/server/engine/live-egress.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { type HRec, recordPrecedes } from '../src/server/kernel/oracles/family-1.ts'
import { checkConservationWindow } from '../src/server/kernel/oracles/family-3.ts'
import { matchesHydratedRecord, toOracleRecord } from '../src/server/kernel/support/hydrate-2.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { watchedRun } from './helpers/watched-run.ts'
import { answering } from './helpers/result-arms.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const ORDER = '/v1/orders/1001'
const PRECEDES = 'action_precedes_baseline_readback'

/**
 * A shop whose checkout settles a 100 order at whatever it was sent (`isStrict`: its clean twin charges the whole total),
 * driven through the real egress in one held millisecond.
 */
async function shop(
  t: TestContext,
  { isStrict = false, setup = { status: 200, state: 'done' } } = {},
) {
  let order: Record<string, unknown> = { id: 1001, subtotal: 100, status: 'pending' }
  let releaseHeld = (): void => undefined
  let heldArrived = (): void => undefined
  const held = new Promise<void>(resolve => (releaseHeld = resolve))
  const arrived = new Promise<void>(resolve => (heldArrived = resolve))
  const { origin } = await listenDisposable(t, (req, res) => {
    const answer = (status: number, json: unknown) => {
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(json))
    }
    req.resume()
    req.on('end', () => {
      if (req.method === 'GET') return answer(200, order)
      if (req.url?.endsWith('/note'))
        return answer(setup.status, { note_id: 'n-77', state: setup.state })
      if (req.url?.endsWith('/held-note')) {
        heldArrived()
        return void held.then(() => answer(200, { note_id: 'n-78', state: 'done' }))
      }
      order = {
        ...{ id: 1001, subtotal: 100, total: 100, status: 'paid' },
        amount_paid: isStrict ? 100 : 50,
      }
      return answer(200, { id: 1001, status: 'paid' })
    })
  })
  const persona = {
    handle: 'member_a',
    tenantRef: 'org-a',
    authKind: 'bearer',
    secret: 'memberToken0815',
  } as const
  const { egress } = watchedRun(t, { origins: [origin], personas: [persona] })
  const transport = answering(createV9BrokerTransport(egress))
  const now = Date.now()
  t.mock.method(Date, 'now', () => now)
  const send = async (method: 'GET' | 'POST', path = ORDER): Promise<string> => {
    const { exchangeId } = await transport({
      round: { kind: 'no_round', reason: 'test' },
      hopCustody: 'isolated_prove',
      origin,
      method,
      path,
      principalId: 'member_a',
      headers: method === 'POST' ? { 'content-type': 'application/json' } : {},
      ...(method === 'POST' ? { body: JSON.stringify({ amount: 50 }) } : {}),
    })
    assert.ok(exchangeId)
    return exchangeId
  }
  const checkout = () => send('POST', `${ORDER}/checkout`)
  return { factLog: egress.factLog, send, checkout, arrived, releaseHeld }
}

/** The verdict as `settleTerminalOracle` asks for it: bound reads, and the round's writes named by no one. */
function verdict(
  factLog: HostFactLog,
  ids: { base?: string; fin: string; writes: readonly string[] },
) {
  const { base, fin, writes } = ids
  const cited = factLog.orderedExchanges().map(f => f.exchangeId)
  return defaultTerminalOracleRegistry.evaluate(
    factLog,
    {
      kind: 'v8_family',
      family: 'economic_conservation',
      rawInput: {
        ...{ equation: 'underpaid_fulfillment', finalReadback: fin },
        ...(base === undefined ? {} : { baselineReadback: base }),
      },
      econCtx: {
        preChainControlExchangeIds: [],
        termHopExchangeIds: writes,
        postChainReadbackExchangeIds: [],
        citedExchangeIds: cited,
      },
    },
    {},
  )
}

/** The same log as a writer without a run-wide order would have left it. */
function withoutRunOrder(log: HostFactLog): HostFactLog {
  const transcript = log.toHostSignedTranscript()
  const entries = (transcript.entries ?? []).map(e => {
    const { runSentOrder: _sent, runDoneOrder: _done, ...rest } = e as typeof e & HydratableEntry
    return rest
  })
  return HostFactLog.fromTranscript({
    ...transcript,
    entries: entries as typeof transcript.entries,
  })
}

describe('real egress: hops that share one millisecond', () => {
  test('TP twin: GET -> POST -> GET confirms, and only through the run-wide order', async t => {
    const { factLog, send, checkout } = await shop(t)
    const base = await send('GET')
    const writes = [await checkout()]
    const fin = await send('GET')
    const facts = factLog.orderedExchanges()
    assert.equal(new Set(facts.flatMap(f => [f.startedAt, f.endedAt])).size, 1, 'one millisecond')

    const entriesById = new Map<string, HydratableEntry>(
      (factLog.toHostSignedTranscript().entries ?? []).map(e => [e.exchangeId, e]),
    )
    const idx = { entriesById }
    const recs = [base, ...writes, fin].map(id => toOracleRecord(entriesById.get(id)!, 'sig'))
    recs.slice(1).forEach((rec, i) => assert.ok(recordPrecedes(recs[i]!, rec)))
    for (const rec of recs) {
      assert.ok(matchesHydratedRecord(rec, idx, 'sig'))
      const moved = { ...rec, runDoneOrder: rec.runDoneOrder! + 1 }
      assert.equal(
        matchesHydratedRecord(moved, idx, 'sig'),
        false,
        'an edited order is not the record',
      )
      const { runSentOrder: _sent, ...cut } = rec
      assert.equal(matchesHydratedRecord(cut, idx, 'sig'), false, 'nor is a dropped one')
    }

    const v = verdict(factLog, { base, fin, writes })
    assert.equal(v.confirmed, true, v.reason)
    const unstamped = verdict(withoutRunOrder(factLog), { base, fin, writes })
    assert.equal(unstamped.confirmed, false, 'one shared millisecond alone orders nothing')
  })

  test('TP twin: a baseline the host picks itself confirms in one shared millisecond', async t => {
    const { factLog, send, checkout } = await shop(t)
    await send('GET')
    const writes = [await checkout()]
    const fin = await send('GET')
    const v = verdict(factLog, { fin, writes })
    assert.equal(v.confirmed, true, v.reason)
  })

  test('clean twin: an app that charges the whole total is not confirmed', async t => {
    const { factLog, send, checkout } = await shop(t, { isStrict: true })
    const base = await send('GET')
    const writes = [await checkout()]
    const fin = await send('GET')
    assert.equal(verdict(factLog, { base, fin, writes }).confirmed, false)
  })

  test('FP pin: a write still in flight when the baseline was read is never dropped', async t => {
    const { factLog, send, checkout, arrived, releaseHeld } = await shop(t)
    const straddling = send('POST', `${ORDER}/held-note`)
    await arrived
    const base = await send('GET')
    releaseHeld()
    const writes = [await straddling, await checkout()]
    const fin = await send('GET')
    const [w, b] = [writes[0]!, base].map(id => factLog.getExchange(id)!)
    assert.ok(w!.runSentOrder! < b!.runDoneOrder! && w!.runDoneOrder! > b!.runSentOrder!)
    const v = verdict(factLog, { base, fin, writes })
    assert.equal(v.confirmed, false)
    assert.match(v.reason, new RegExp(PRECEDES))
  })

  for (const setup of [
    { status: 200, state: 'done' },
    { status: 202, state: 'done' },
    { status: 200, state: 'pending' },
  ])
    test(`FP pin: a setup write answered ${setup.status} ${setup.state} may land later, so it stays`, async t => {
      const { factLog, send, checkout } = await shop(t, { setup })
      const note = await send('POST', `${ORDER}/note`)
      const base = await send('GET')
      const writes = [note, await checkout()]
      const fin = await send('GET')
      const v = verdict(factLog, { base, fin, writes })
      assert.equal(v.confirmed, false)
      assert.match(v.reason, new RegExp(PRECEDES))
    })

  test('two rounds share one counter: every later hop has a higher order', async t => {
    const { factLog, send, checkout } = await shop(t)
    const ids: string[] = []
    for (let round = 0; round < 2; round++) ids.push(await send('GET'), await checkout())
    const orders = ids.flatMap(id => {
      const { runSentOrder, runDoneOrder } = factLog.getExchange(id)!
      assert.ok(runSentOrder !== undefined && runDoneOrder !== undefined)
      return [runSentOrder, runDoneOrder]
    })
    assert.equal(new Set(orders).size, orders.length, 'no two marks of the run collide')
    assert.deepEqual(
      orders,
      [...orders].sort((a, b) => a - b),
    )
  })
})

const T0 = 1_796_000_000_000
type Order = readonly [sent: number, done: number] | null
/** One exchange of millisecond `T0 + ms`, with the run-wide order `order`. */
function entry(id: string, method: 'GET' | 'POST', ms: number, order: Order): HydratableEntry {
  const json = method === 'GET' ? { balance: 100 } : { note_id: 'n-77', state: 'done' }
  return {
    exchangeId: id,
    timestampMs: T0 + ms,
    origin: 'http://127.0.0.1',
    hostSignature: `host-sig-u02-${id}`,
    ...(order ? { runSentOrder: order[0], runDoneOrder: order[1] } : {}),
    step: {
      ...{ arm: 'probe', method, route: ORDER, pathAndQuery: ORDER, status: 200 },
      ...{ actor: { handle: 'member_a' }, json, body: JSON.stringify(json) },
    },
  }
}
const rec = (id: string, method: 'GET' | 'POST', ms: number, order: Order): HRec =>
  toOracleRecord(entry(id, method, ms, order), '')

describe('recordPrecedes', () => {
  const pair = (a: Partial<HRec>, b: Partial<HRec>) =>
    recordPrecedes({ ...rec('a', 'GET', 0, null), ...a }, { ...rec('b', 'POST', 0, null), ...b })
  const clock = (startedAt: number, endedAt: number) => ({
    ...{ timestampMs: T0 + startedAt, startedAt: T0 + startedAt, endedAt: T0 + endedAt },
  })
  const run = (runSentOrder: number, runDoneOrder: number) => ({ runSentOrder, runDoneOrder })

  test('one shared millisecond orders only through two run-wide orders', () => {
    assert.equal(pair({ ...clock(0, 0), ...run(1, 2) }, { ...clock(0, 0), ...run(3, 4) }), true)
    assert.equal(pair(clock(0, 0), clock(0, 0)), false)
    assert.equal(pair({ ...clock(0, 0), ...run(1, 2) }, clock(0, 0)), false)
    assert.equal(pair(run(1, 2), run(3, 4)), true, 'untimed but for their instants')
  })

  test('a straddle on either axis, a malformed stamp or a mixed clock orders nothing', () => {
    assert.equal(pair({ ...clock(0, 0), ...run(1, 3) }, { ...clock(0, 0), ...run(2, 4) }), false)
    assert.equal(pair({ ...clock(0, 9), ...run(1, 3) }, { ...clock(20, 30), ...run(2, 4) }), false)
    assert.equal(pair({ ...clock(0, 9), ...run(1, 2) }, { ...clock(5, 12), ...run(3, 4) }), false)
    assert.equal(pair({ ...clock(0, 1), ...run(2, 1) }, { ...clock(5, 6), ...run(3, 4) }), false)
    assert.equal(pair({ ...clock(0, 1), runDoneOrder: 2 }, { ...clock(5, 6), ...run(3, 4) }), false)
    assert.equal(pair({ ...clock(0, 1), ...run(1, 2) }, run(3, 4)), false)
  })

  test('records without a run-wide order keep the strict host clock', () => {
    assert.equal(pair(clock(0, 1), clock(2, 3)), true)
    assert.equal(pair(clock(0, 2), clock(2, 3)), false)
  })

  test('FP pin: concurrent writes of one millisecond never pass the window', () => {
    const windowOf = (base: Order, act: Order) =>
      checkConservationWindow({
        verifySignature: () => true,
        baselineReadback: rec('base', 'GET', 0, base),
        actions: [rec('act', 'POST', 0, act)],
        finalReadback: rec('fin', 'GET', 5, [7, 8]),
      })
    assert.equal(windowOf([1, 2], [3, 4]), null)
    assert.equal(windowOf([1, 3], [2, 4]), PRECEDES)
    assert.equal(windowOf([1, 2], null), PRECEDES)
  })
})

describe('the baseline read the host picks itself', () => {
  const picked = (entries: readonly HydratableEntry[]) => {
    const ids = entries.map(e => e.exchangeId)
    const out = hydrateV8OracleInput(
      'economic_conservation',
      { equation: 'balance_minting', finalReadback: 'fin' },
      { entriesById: new Map(entries.map(e => [e.exchangeId, e])) },
      '',
      {
        preChainControlExchangeIds: [],
        termHopExchangeIds: ids.filter(id => id.startsWith('w')),
        postChainReadbackExchangeIds: [],
        citedExchangeIds: ids,
      },
    )
    return {
      base: (out.baselineReadback as HRec | undefined)?.id,
      actions: (out.actions as readonly HRec[]).map(a => a.id),
    }
  }

  const windowErr = (entries: readonly HydratableEntry[]) => {
    const [b, a, f] = ['base', 'w1', 'fin'].map(id =>
      toOracleRecord(
        entries.find(e => e.exchangeId === id)!,
        '',
      ),
    )
    return checkConservationWindow({
      verifySignature: () => true,
      baselineReadback: b!,
      actions: [a!],
      finalReadback: f!,
    })
  }

  test('a read of the millisecond of the action is a baseline only under the run-wide order', () => {
    const entries = (base: Order, act: Order, fin: Order) => [
      entry('base', 'GET', 5, base),
      entry('w1', 'POST', 5, act),
      entry('fin', 'GET', 9, fin),
    ]
    const ordered = entries([1, 2], [3, 4], [5, 6])
    assert.equal(picked(ordered).base, 'base')
    assert.equal(windowErr(ordered), null)
    for (const unordered of [entries(null, null, null), entries([1, 3], [2, 4], [5, 6])]) {
      assert.equal(picked(unordered).base, 'base')
      assert.equal(windowErr(unordered), PRECEDES)
    }
  })

  test('FP pin: a straddling read is refused by the window, never swapped for an older one', () => {
    const entries = [
      entry('base', 'GET', 5, [5, 7]),
      entry('older', 'GET', 0, [1, 2]),
      entry('w1', 'POST', 5, [6, 8]),
      entry('fin', 'GET', 9, [9, 10]),
    ]
    assert.equal(picked(entries).base, 'base')
    assert.equal(windowErr(entries), PRECEDES)
  })

  test('a setup write stays an action, also one that landed first', () => {
    const entries = (setup: Order, base: Order) => [
      entry('w0', 'POST', 0, setup),
      entry('base', 'GET', 0, base),
      entry('w1', 'POST', 0, [5, 6]),
      entry('fin', 'GET', 0, [7, 8]),
    ]
    assert.deepEqual(picked(entries([1, 2], [3, 4])).actions, ['w0', 'w1'])
    assert.deepEqual(picked(entries([1, 3], [2, 4])).actions, ['w0', 'w1'])
  })
})
