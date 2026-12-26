// @kernel
/**
 * A wallet answers every debit `202 Accepted` and applies it at once. The serial control runs before the burst window
 * and its full effect is read back (20 -> 14) before the baseline, so it cannot still land inside the burst window.
 * The unsettled-write veto must not treat that cited, already observed serial control as a pending uncited writer.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import {
  buildRaceConservationReceipt,
  factLogFromScriptExchanges,
} from './helpers/agent-script-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4521'
const AMOUNT = 6
const DEBIT = JSON.stringify({ amount: AMOUNT })

type Wire = Pick<ScriptProofExchange, 'method' | 'pathAndQuery' | 'status'> &
  Partial<ScriptProofExchange>
type Write = { path?: string; status: number; burst?: boolean }

/** Host recorder: exchanges get strictly ordered seq and spans; only burst members overlap each other. */
function recorder() {
  const log: ScriptProofExchange[] = []
  let clock = 10_000
  const push = (id: string, span: readonly [number, number], rest: Wire, body: unknown) =>
    log.push({
      exchangeId: id,
      seq: log.length + 1,
      op: 'http',
      startedAt: span[0],
      endedAt: span[1],
      origin: ORIGIN,
      personaHandle: 'member_a',
      requestHeaders: { 'content-type': 'application/json' },
      body: JSON.stringify(body),
      ...rest,
    })
  const tick = (): readonly [number, number] => [(clock += 100), clock + 10]
  const write = (id: string, w: Write, span = tick()) =>
    push(
      id,
      span,
      {
        method: 'POST',
        pathAndQuery: w.path ?? '/api/debit',
        status: w.status,
        requestBody: DEBIT,
        ...(w.burst ? { op: 'race', raceBatchId: 'race_batch_async_1' } : {}),
      },
      { accepted: w.status < 300 },
    )
  const read = (id: string, balance: number) =>
    push(id, tick(), { method: 'GET', pathAndQuery: '/api/wallet', status: 200 }, { balance })
  const burst = (statuses: readonly number[]) => {
    const start = (clock += 100)
    statuses.forEach((status, i) =>
      write(`b${i + 1}`, { status, burst: true }, [start + i, start + 50 + i]),
    )
  }
  return { log, write, read, burst }
}

/** Serial control, then a burst of three debits. `atomic` is the only difference between the vulnerable app and its fix. */
function walletRun(o: { atomic: boolean; ack?: number; uncitedDeposit?: boolean }) {
  const ack = o.ack ?? 202
  const r = recorder()
  let balance = 20
  const debit = (seen: () => number): number => {
    if (seen() < AMOUNT) return 409
    balance -= AMOUNT
    return ack
  }
  const now = () => balance
  r.read('spre', balance)
  r.write('s1', { status: debit(now) })
  r.read('spost', balance)
  if (o.uncitedDeposit) r.write('dep', { path: '/api/deposit', status: 202 })
  r.read('base', balance)
  const stale = balance
  r.burst([1, 2, 3].map(() => debit(o.atomic ? now : () => stale)))
  r.read('post', balance)
  // The app does enforce the floor on its own when requests do not overlap.
  const late = debit(now)
  assert.equal(late, 409)
  r.write('late', { status: late })
  return r.log
}

function verdict(
  log: ScriptProofExchange[],
  burstExchangeIds = ['b1', 'b2', 'b3'],
  serialExchangeIds = ['s1'],
) {
  const built = buildRaceConservationReceipt(
    {
      exchangeIds: [],
      vulnClass: 'race_double_spend',
      balanceField: 'balance',
      baselineExchangeId: 'base',
      burstExchangeIds,
      postExchangeId: 'post',
      serialPreExchangeId: 'spre',
      serialExchangeIds,
      serialPostExchangeId: 'spost',
    },
    factLogFromScriptExchanges(log),
    ORIGIN,
    'wallet debit burst',
  )
  assert.ok(built, 'host builder accepts the cited exchanges')
  return verifyReceipt(built.receipt, built.transcript)
}

test('TP twin: a cited 202 serial control read back before the baseline does not veto a negative balance', () => {
  const v = verdict(walletRun({ atomic: false }))
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence?.violationKind, 'negative_balance')
  assert.equal(v.evidence?.preBalance, 14)
  assert.equal(v.evidence?.postBalance, -4)
})

test('control: the same run acknowledged with 200 confirms', () => {
  const v = verdict(walletRun({ atomic: false, ack: 200 }))
  assert.equal(v.confirmed, true, v.reason)
})

test('clean twin: an atomic balance check refuses the third debit and the receipt rejects', () => {
  for (const ack of [200, 202]) {
    const v = verdict(walletRun({ atomic: true, ack }))
    assert.equal(v.confirmed, false, `atomic app acknowledged with ${ack}`)
  }
})

test('decoy: an uncited 202 deposit before the baseline still vetoes the window', () => {
  const v = verdict(walletRun({ atomic: false, uncitedDeposit: true }))
  assert.equal(v.confirmed, false)
  // The control isolates the deposit as the cause: with settled debits it is the only unsettled writer.
  const settled = verdict(walletRun({ atomic: false, ack: 200, uncitedDeposit: true }))
  assert.match(settled.reason, /Exchange dep may change the balance/)
})

test('decoy: cited 202 burst members still queued at the serial window are not an under-debit', () => {
  // Honest queue: one of two accepted debits is applied by the post readback, the other is still pending.
  const r = recorder()
  r.read('base', 100)
  r.burst([202, 202])
  r.read('post', 94)
  r.read('spre', 94)
  r.write('s1', { status: 200 })
  r.read('spost', 88)
  assert.equal(verdict(r.log, ['b1', 'b2']).confirmed, false)
})

test('decoy: a cited 202 serial control whose effect was not read back proves nothing', () => {
  // Honest queue: the serial debit is still pending at its own post-readback and lands during the burst.
  const r = recorder()
  r.read('spre', 20)
  r.write('s1', { status: 202 })
  r.read('spost', 20)
  r.read('base', 20)
  r.burst([200, 200])
  r.read('post', 2)
  const v = verdict(r.log, ['b1', 'b2'])
  assert.equal(v.confirmed, false)
  assert.match(v.reason, /Serial control under-debited/)
})

test('decoy: two cited 202 serial controls read back only an aggregate, so either may still be queued', () => {
  const r = recorder()
  r.read('spre', 100)
  r.write('s1', { status: 202 })
  r.write('s2', { status: 202 })
  r.read('spost', 88)
  r.read('base', 88)
  r.burst([200, 200])
  r.read('post', 82)
  const v = verdict(r.log, ['b1', 'b2'], ['s1', 's2'])
  assert.equal(v.confirmed, false)
  assert.match(v.reason, /Exchange s1 may change the balance/)
})
