/**
 * QA-55351BC6B-ABSENT-BASELINE (R3-05): one shared observed-baseline delta primitive (`typed-baseline.ts`). A persisted
 * or numeric delta exists only against a baseline the host observed and bound; an unread, undecodable, cut,
 * duplicate-key, mutation-shaped or off-origin baseline is `absent` and the delta fails closed (never `0`).
 *
 * - n1: a same-read baseline the host could not fingerprint never folds into a bracketing readback delta.
 * - n2: an over_refund cumulative final refund total is a window delta only against an observed baseline refund.
 * - n4: a conserved_balance readback observes the balance only as a state read on the burst origin.
 * - n14: a post-burst serial 2xx then 409 never proves a cap overshoot without the cap observed on the readbacks.
 *
 * Every rejecting pin sits next to a confirming clean twin.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { hasBracketingBaselineDelta } from '../src/server/kernel/invariants/crypto-forgery.ts'
import {
  observedFiniteNonNeg,
  observedNumericDelta,
  observedReadbackObservation,
  type ObservedNumericDelta,
} from '../src/server/kernel/support/typed-baseline.ts'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import {
  defaultTerminalOracleRegistry,
  type TerminalOraclePointerRef,
} from '../src/server/terminal-oracle-registry.ts'
import type { HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import {
  buildRaceConservationReceipt,
  factLogFromScriptExchanges,
} from './helpers/agent-script-receipt.ts'

// --- The primitive ---------------------------------------------------------------------------------------------------

test('@kernel typed baseline: observedFiniteNonNeg observes only finite numbers >= 0 (never defaults to 0)', () => {
  assert.deepEqual(observedFiniteNonNeg(0, 'r'), { kind: 'observed', value: 0 })
  assert.deepEqual(observedFiniteNonNeg(12.5, 'r'), { kind: 'observed', value: 12.5 })
  for (const v of [undefined, null, NaN, Infinity, -Infinity, -1, '5', {}, [3], true])
    assert.deepEqual(observedFiniteNonNeg(v, 'r'), { kind: 'absent', reason: 'r' }, String(v))
})

test('@kernel typed baseline: observedNumericDelta is observed only when both endpoints are', () => {
  const seen = (n: number) => observedFiniteNonNeg(n, 'never')
  const gone = (reason: string) => observedFiniteNonNeg(undefined, reason)
  assert.deepEqual(observedNumericDelta(seen(3), seen(10)), {
    kind: 'observed',
    before: 3,
    after: 10,
    delta: 7,
  })
  assert.deepEqual(observedNumericDelta(gone('base'), seen(10)), {
    kind: 'unproven',
    reason: 'base',
  })
  assert.deepEqual(observedNumericDelta(seen(3), gone('after')), {
    kind: 'unproven',
    reason: 'after',
  })
  assert.deepEqual(observedNumericDelta(gone('base'), gone('after')), {
    kind: 'unproven',
    reason: 'base',
  })
  const unproven: ObservedNumericDelta = observedNumericDelta(gone('b'), seen(1))
  // @ts-expect-error an unproven delta carries no operands (readable only after narrowing to `observed`)
  const noOperands: number = unproven.delta
  assert.equal(noOperands, undefined)
})

test('@kernel typed baseline: observedReadbackObservation enforces presence, read, binding and a readable value', () => {
  type E = { read: boolean; bound: boolean; value?: number }
  const reasons = {
    missing: 'missing',
    notRead: 'not_read',
    unbound: 'unbound',
    unreadable: 'unreadable',
  }
  const observe = (e: E | undefined) =>
    observedReadbackObservation(
      e,
      x => x.read,
      x => x.bound,
      x => x.value,
      reasons,
    )
  assert.deepEqual(observe(undefined), { kind: 'absent', reason: 'missing' })
  assert.deepEqual(observe({ read: false, bound: true, value: 1 }), {
    kind: 'absent',
    reason: 'not_read',
  })
  assert.deepEqual(observe({ read: true, bound: false, value: 1 }), {
    kind: 'absent',
    reason: 'unbound',
  })
  assert.deepEqual(observe({ read: true, bound: true }), { kind: 'absent', reason: 'unreadable' })
  assert.deepEqual(observe({ read: true, bound: true, value: 0 }), { kind: 'observed', value: 0 })
})

// --- n1: bracketing readback delta ----------------------------------------------------------------------------------

const DOC = '/v1/docs/d1'
const docEx = (id: string, ts: number, method: string, json?: unknown): HydratableEntry =>
  ({
    exchangeId: id,
    origin: 'https://api.example.test',
    timestampMs: ts,
    actorPersona: 'alice',
    step: {
      arm: method === 'GET' ? 'control' : 'probe',
      method,
      pathAndQuery: DOC,
      status: 200,
      actor: { handle: 'alice' },
      ...(json === undefined ? {} : { json }),
    },
  }) as HydratableEntry

test('@kernel n1: an unfingerprinted same-read baseline never folds into a bracketing delta', () => {
  const pre = docEx('pre', 500, 'GET', { title: 'draft', words: 3 })
  const cut = docEx('pre_cut', 600, 'GET')
  const term = docEx('term', 1000, 'PATCH')
  const rb = docEx('rb', 1200, 'GET', { title: 'final', words: 9 })
  const byId = (...es: HydratableEntry[]) => new Map(es.map(e => [e.exchangeId, e] as const))
  // Clean twin: every same-read baseline is observed and differs, so the delta brackets the probe.
  assert.equal(hasBracketingBaselineDelta(rb, term, byId(pre, term, rb)), true)
  // The bodiless baseline may already show the post state: the fold is `unproven`, never a delta.
  assert.equal(hasBracketingBaselineDelta(rb, term, byId(pre, cut, term, rb)), false)
})

// --- n2: over_refund baseline refund ---------------------------------------------------------------------------------

const KEY = 'qa-s2-absent-baseline-signing-key-01'
const T0 = 1_700_000_000_000
type Unsigned = Omit<HostTranscriptEntry, 'hostSignature'>
const sign = (u: Unsigned): HostTranscriptEntry => ({ ...u, hostSignature: signHostRecord(u, KEY) })
const refundActor = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
} as const
const refundEx = (id: string, seq: number, method: string, body: string): HostTranscriptEntry => {
  const path = method === 'GET' ? '/v1/orders/1001' : '/v1/orders/1001/refund'
  let json: unknown
  try {
    json = JSON.parse(body) as unknown
  } catch {
    json = undefined // an undecodable body records no JSON reading
  }
  return sign({
    exchangeId: id,
    seq,
    timestampMs: T0 + 100 * seq,
    actorPersona: 'member_a',
    step: {
      id,
      arm: method === 'GET' ? 'control' : 'probe',
      method,
      route: path,
      pathAndQuery: path,
      status: 200,
      actor: refundActor,
      requestHeaders: {},
      ...(json === undefined ? {} : { json }),
      body,
      ...(method === 'GET' ? {} : { requestJson: {}, requestBody: '{}' }),
    },
  })
}
const OVER_REFUND: TerminalOraclePointerRef = {
  kind: 'v8_family',
  family: 'economic_conservation',
  rawInput: {
    equation: 'over_refund',
    baselineReadback: 'r_base',
    actions: ['r_a1'],
    finalReadback: 'r_fin',
  },
}
/** The refund action reports no amount, so the refunded total is read off the final cumulative ledger. */
const overRefund = (baseBody: string) =>
  defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({
      entries: [
        refundEx('r_base', 1, 'GET', baseBody),
        refundEx('r_a1', 2, 'POST', '{"ok":true}'),
        refundEx('r_fin', 3, 'GET', '{"id":"1001","paid_cents":100,"refunded_total_cents":150}'),
      ],
    }),
    OVER_REFUND,
    { signingKey: KEY },
  )

test('@kernel n2: a cumulative refund total confirms only against an observed baseline refund', () => {
  // Clean twin: the baseline observes refunded_total 0, so 150 refunded against a paid 100 is a window over-refund.
  const twin = overRefund('{"id":"1001","paid_cents":100,"refunded_total_cents":0}')
  assert.equal(twin.confirmed, true, twin.reason)
  // The baseline never reads the refund ledger: the 150 may all predate the probe.
  const unread = overRefund('{"id":"1001","paid_cents":100,"state":"paid"}')
  assert.equal(unread.confirmed, false, unread.reason)
  // A repeated key: a first-value reader sees 150 already refunded where last-wins JSON.parse sees 0.
  const dup = overRefund(
    '{"id":"1001","paid_cents":100,"refunded_total_cents":150,"refunded_total_cents":0}',
  )
  assert.equal(dup.confirmed, false, dup.reason)
  // An undecodable baseline observes nothing at all.
  const opaque = overRefund('<html>order 1001</html>')
  assert.equal(opaque.confirmed, false, opaque.reason)
})

// --- n4 / n14: conserved_balance readbacks and over_credit -----------------------------------------------------------

const ORIGIN = 'http://127.0.0.1:4530'
const BATCH = 'race_batch_qa_s2'
type Ex = {
  id: string
  at: readonly [number, number]
  status?: number
  balance?: number
  limit?: number
  write?: boolean
  burst?: boolean
  path?: string
}
const conservedEx = (e: Ex, seq: number): ScriptProofExchange => ({
  exchangeId: e.id,
  seq,
  op: e.burst ? 'race' : 'http',
  ...(e.burst ? { raceBatchId: BATCH } : {}),
  startedAt: 10_000 + e.at[0],
  endedAt: 10_000 + e.at[1],
  method: e.write ? 'POST' : 'GET',
  pathAndQuery: e.path ?? (e.write ? '/api/credit' : '/api/wallet'),
  origin: ORIGIN,
  status: e.status ?? 200,
  personaHandle: 'member_a',
  requestHeaders: { 'content-type': 'application/json' },
  ...(e.write ? { requestBody: JSON.stringify({ amount: 10 }) } : {}),
  body: JSON.stringify(
    e.balance === undefined
      ? { ok: true }
      : { balance: e.balance, ...(e.limit === undefined ? {} : { limit: e.limit }) },
  ),
})
const conserved = (list: readonly Ex[], cite: Record<string, string | string[]>) => {
  const built = buildRaceConservationReceipt(
    { exchangeIds: [], vulnClass: 'race_double_spend', balanceField: 'balance', ...cite },
    factLogFromScriptExchanges(list.map(conservedEx)),
    ORIGIN,
    'wallet credit burst',
  )
  assert.ok(built, 'host builder accepts the cited exchanges')
  return verifyReceipt(built.receipt, built.transcript)
}
const REJECTION_CITE = {
  baselineExchangeId: 'base',
  burstExchangeIds: ['b1', 'b2'],
  postExchangeId: 'post',
  serialExchangeIds: ['s1', 's2'],
}
/** 2 overlapping credits of 10 move 0 -> 20; serially one more credit lands, then the server refuses (409). */
const creditRace = (limit?: number): Ex[] => [
  { id: 'base', at: [0, 10], balance: 0, ...(limit === undefined ? {} : { limit }) },
  { id: 'b1', at: [100, 160], write: true, burst: true },
  { id: 'b2', at: [105, 165], write: true, burst: true },
  { id: 'post', at: [300, 310], balance: 20, ...(limit === undefined ? {} : { limit }) },
  { id: 's1', at: [500, 510], write: true },
  { id: 's2', at: [700, 710], write: true, status: 409 },
]

test('@kernel n14: an honest cap-3 server (2 burst + 1 serial 2xx + 1 serial 409) never confirms over_credit', () => {
  const honest = conserved(creditRace(), REJECTION_CITE)
  assert.equal(honest.confirmed, false, honest.reason)
  assert.equal(honest.failureCode, 'remediation_balance_conserved')
  // A cap the burst never crosses is no overshoot either.
  const under = conserved(creditRace(30), REJECTION_CITE)
  assert.equal(under.confirmed, false, under.reason)
  // Clean twin: both readbacks observe the cap (10) and the burst crosses it by two credits.
  const twin = conserved(creditRace(10), REJECTION_CITE)
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(twin.evidence?.violationKind, 'over_credit')
  assert.equal(twin.evidence?.capValue, 10)
})

/** REST wallet under-debit: 2 overlapping withdrawals of 10 move 100 -> 90; serial withdraws exactly 10. */
const debitRace = (over: Partial<Record<string, Partial<Ex>>> = {}): Ex[] =>
  (
    [
      { id: 'base', at: [0, 10], balance: 100 },
      { id: 'b1', at: [100, 160], write: true, burst: true },
      { id: 'b2', at: [105, 165], write: true, burst: true },
      { id: 'post', at: [300, 310], balance: 90 },
      { id: 'spre', at: [400, 410], balance: 90 },
      { id: 's1', at: [500, 510], write: true },
      { id: 'spost', at: [600, 610], balance: 80 },
    ] as Ex[]
  ).map(e => ({ ...e, ...over[e.id] }))
const DEBIT_CITE = {
  baselineExchangeId: 'base',
  burstExchangeIds: ['b1', 'b2'],
  postExchangeId: 'post',
  serialPreExchangeId: 'spre',
  serialExchangeIds: ['s1'],
  serialPostExchangeId: 'spost',
}

test('@kernel n4: every conserved readback must be a state read; a mutation response observes no balance', () => {
  const twin = conserved(debitRace(), DEBIT_CITE)
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(twin.evidence?.violationKind, 'under_debit')
  // The same POST /api/wallet on every readback (one exact request, so the read keys still agree) is a mutation.
  const write = { write: true, path: '/api/wallet' }
  const mutating = conserved(
    debitRace({ base: write, post: write, spre: write, spost: write }),
    DEBIT_CITE,
  )
  assert.equal(mutating.confirmed, false, mutating.reason)
  assert.match(mutating.reason, /Baseline readback must be a state-read operation/)
  // A serial readback that is a mutation never observes the serial boundary either.
  const serialWrite = conserved(debitRace({ spost: write }), DEBIT_CITE)
  assert.equal(serialWrite.confirmed, false, serialWrite.reason)
})
