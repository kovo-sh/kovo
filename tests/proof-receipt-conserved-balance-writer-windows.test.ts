/**
 * BH72-CONSERVED-BALANCE-WRITER-WINDOWS: a conserved_balance delta is attributable to the cited burst only when
 * (1) burst and serial mutations send one exact request (method + resource + actor + raw body bytes), so the serial
 * control observed on the readback object binds the burst to that object; (2) no other host-transcript writer lies
 * inside a measured readback window, by host order or wall clock; (3) each readback window lies fully outside every
 * burst window (host seq is completion-ordered). Every rejecting pin sits next to a confirming clean twin.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { verifyReceipt, type ScriptProofExchange } from '../src/server/proof-receipt.ts'
import {
  buildRaceConservationReceipt,
  factLogFromScriptExchanges,
} from './helpers/agent-script-receipt.ts'

const ORIGIN = 'http://127.0.0.1:4520'
const BATCH = 'race_batch_bh72_1'
const HEADERS = { 'content-type': 'application/json' }

type Ex = {
  id: string
  at: readonly [number, number]
  status?: number | null
  balance?: number
  capLimit?: number
} & (
  | { kind: 'read'; path?: string; body?: string }
  | { kind: 'write'; path?: string; body: string; burst?: boolean }
)

function exchange(e: Ex, seq: number): ScriptProofExchange {
  const write = e.kind === 'write'
  return {
    exchangeId: e.id,
    seq,
    op: write && e.burst ? 'race' : 'http',
    ...(write && e.burst ? { raceBatchId: BATCH } : {}),
    startedAt: 10_000 + e.at[0],
    endedAt: 10_000 + e.at[1],
    method: write || e.body ? 'POST' : 'GET',
    pathAndQuery: e.path ?? (write ? '/api/withdraw' : '/api/wallet'),
    origin: ORIGIN,
    status: e.status === undefined ? 200 : e.status,
    personaHandle: 'member_a',
    requestHeaders: HEADERS,
    ...(e.body ? { requestBody: e.body } : {}),
    body: JSON.stringify(
      write
        ? { ok: true }
        : { balance: e.balance, ...(e.capLimit === undefined ? {} : { limit: e.capLimit }) },
    ),
  }
}

function verdict(list: readonly Ex[], cite: Partial<Record<string, string | string[]>>) {
  const built = buildRaceConservationReceipt(
    { exchangeIds: [], vulnClass: 'race_double_spend', balanceField: 'balance', ...cite },
    factLogFromScriptExchanges(list.map((e, i) => exchange(e, i + 1))),
    ORIGIN,
    'wallet withdraw burst',
  )
  assert.ok(built, 'host builder accepts the cited exchanges')
  return verifyReceipt(built.receipt, built.transcript)
}

const W10 = JSON.stringify({ amount: 10 })
const CITE = {
  baselineExchangeId: 'base',
  burstExchangeIds: ['b1', 'b2'],
  postExchangeId: 'post',
  serialPreExchangeId: 'spre',
  serialExchangeIds: ['s1'],
  serialPostExchangeId: 'spost',
}

/** REST wallet: 2 overlapping withdrawals of 10 move 100 -> 90 (under-debit), serial withdraws exactly 10. */
function rest(over: Partial<Record<string, Partial<Ex>>> = {}, extra: Ex[] = []): Ex[] {
  const base: Ex[] = [
    { id: 'base', kind: 'read', at: [0, 10], balance: 100 },
    { id: 'b1', kind: 'write', at: [100, 160], body: W10, burst: true },
    { id: 'b2', kind: 'write', at: [105, 165], body: W10, burst: true },
    { id: 'post', kind: 'read', at: [300, 310], balance: 90 },
    { id: 'spre', kind: 'read', at: [400, 410], balance: 90 },
    { id: 's1', kind: 'write', at: [500, 510], body: W10 },
    { id: 'spost', kind: 'read', at: [600, 610], balance: 80 },
  ]
  const merged = base.map(e => ({ ...e, ...over[e.id] }) as Ex)
  return [...merged, ...extra].sort((a, b) => a.at[1] - b.at[1])
}

test('conserved_balance clean twin: an attributable REST under-debit still confirms', () => {
  const v = verdict(rest(), CITE)
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence?.violationKind, 'under_debit')
  assert.equal(v.evidence?.actualBurstDebit, 10)
  assert.equal(v.evidence?.expectedBurstDebit, 20)
})

test('conserved_balance rejects burst mutations on another object than the serial control (shared GraphQL path)', () => {
  const spend = (wallet: string) =>
    JSON.stringify({ query: `mutation { spend(wallet: "${wallet}", amount: 1) { ok } }` })
  const read = JSON.stringify({ query: 'query { wallet(id: "A") { balance } }' })
  const gql = (burst: [string, string], post: number, spre: number, spost: number): Ex[] => [
    { id: 'base', kind: 'read', path: '/graphql', body: read, at: [0, 10], balance: 100 },
    {
      id: 'b1',
      kind: 'write',
      path: '/graphql',
      body: spend(burst[0]),
      at: [100, 160],
      burst: true,
    },
    {
      id: 'b2',
      kind: 'write',
      path: '/graphql',
      body: spend(burst[1]),
      at: [105, 165],
      burst: true,
    },
    { id: 'post', kind: 'read', path: '/graphql', body: read, at: [300, 310], balance: post },
    { id: 'spre', kind: 'read', path: '/graphql', body: read, at: [400, 410], balance: spre },
    { id: 's1', kind: 'write', path: '/graphql', body: spend('A'), at: [500, 510] },
    { id: 'spost', kind: 'read', path: '/graphql', body: read, at: [600, 610], balance: spost },
  ]
  // Correct server: the burst debits wallet B, wallet A stays 100; the serial spend on A debits exactly 1.
  const other = verdict(gql(['B', 'B'], 100, 100, 99), CITE)
  assert.equal(other.confirmed, false, 'a burst on another wallet must not confirm under_debit')
  assert.match(other.reason, /does not match the burst mutation/)
  const mixed = verdict(gql(['A', 'B'], 99, 99, 98), CITE)
  assert.equal(mixed.confirmed, false)
  assert.match(mixed.reason, /exact same HTTP method and resource \(path \+ query\), request body/)
  const twin = verdict(gql(['A', 'A'], 99, 99, 98), CITE)
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(twin.evidence?.violationKind, 'under_debit')
})

test('conserved_balance rejects an uncited writer inside the baseline..post window', () => {
  // Burst applied both debits (100 -> 80); an uncited deposit of 10 lands before the post readback (90).
  const deposit: Ex = { id: 'dep', kind: 'write', path: '/api/deposit', body: W10, at: [200, 210] }
  const v = verdict(rest({}, [deposit]), CITE)
  assert.equal(v.confirmed, false, 'an uncited deposit must not confirm under_debit')
  assert.match(v.reason, /Exchange dep may change the balance inside a measured readback window/)
  // Host seq is completion-ordered: a deposit that straddles the post readback is caught by wall clock.
  const straddle: Ex = { ...deposit, at: [290, 320] }
  assert.equal(verdict(rest({}, [straddle]), CITE).confirmed, false)
  // An uncited writer inside the serial pre..post window inflates the serial debit.
  const serialWin: Ex = { ...deposit, at: [450, 460] }
  assert.match(verdict(rest({}, [serialWin]), CITE).reason, /Exchange dep may change/)
  // Clean twin: the same uncited write long after every measured window, and uncited reads in-window.
  const later: Ex = { ...deposit, at: [900, 910] }
  const peek: Ex = { id: 'peek', kind: 'read', at: [200, 210], balance: 90 }
  const twin = verdict(rest({}, [later, peek]), CITE)
  assert.equal(twin.confirmed, true, twin.reason)
})

test('conserved_balance rejects a pending uncited write acknowledged before the baseline (c60-2b9e538ff8)', () => {
  // A correct server applies both debits (100 -> 80); a queued deposit of 10 commits before the post readback (90).
  const deposit = (at: readonly [number, number], status: number | null): Ex => ({
    id: 'dep',
    kind: 'write',
    path: '/api/deposit',
    body: W10,
    at,
    status,
  })
  for (const status of [202, null]) {
    const v = verdict(rest({}, [deposit([-50, -40], status)]), CITE)
    assert.equal(v.confirmed, false, `a ${status} deposit must not confirm under_debit`)
    assert.match(v.reason, /Exchange dep may change the balance/)
    // Between the burst window and the serial window it may still land in the serial window.
    assert.equal(verdict(rest({}, [deposit([350, 360], status)]), CITE).confirmed, false)
  }
  // Clean twins: a settled or refused deposit before the baseline, and a queued one sent after every window.
  for (const dep of [
    deposit([-50, -40], 200),
    deposit([-50, -40], 409),
    deposit([900, 910], 202),
  ]) {
    const twin = verdict(rest({}, [dep]), CITE)
    assert.equal(twin.confirmed, true, twin.reason)
    assert.equal(twin.evidence?.violationKind, 'under_debit')
  }
})

test('conserved_balance rejects a cited serial mutation between the burst and the post readback', () => {
  // Serial-rejection path: the cited serial 2xx lands before the post readback, so its credit is in the delta.
  const credit = (over: Partial<Record<string, Partial<Ex>>>) =>
    rest({
      base: { balance: 0 },
      post: { balance: 20 },
      ...over,
    }).filter(e => e.id !== 'spre' && e.id !== 'spost')
  const { baselineExchangeId, burstExchangeIds, postExchangeId } = CITE
  const cite = {
    baselineExchangeId,
    burstExchangeIds,
    postExchangeId,
    serialExchangeIds: ['s1', 's2'],
  }
  const s2: Ex = { id: 's2', kind: 'write', body: W10, at: [700, 710], status: 409 }
  const between = [...credit({ s1: { at: [200, 210] } }), s2].sort((a, b) => a.at[1] - b.at[1])
  const v = verdict(between, cite)
  assert.equal(v.confirmed, false, 'a serial credit inside the window must not confirm over_credit')
  assert.match(v.reason, /Exchange s1 may change the balance/)
  // QA-55351BC6B n14: the former clean twin (0 -> 20, serial 2xx then 409) is an honest cap-3 server accepting 2 burst
  // + 1 serial credit then refusing: with no cap observed on the readbacks it must reject, never infer over_credit.
  const honestCap3 = verdict([...credit({}), s2], cite)
  assert.equal(honestCap3.confirmed, false, honestCap3.reason)
  assert.equal(honestCap3.failureCode, 'remediation_balance_conserved')
  // Observed-cap twin: both readbacks carry the cap (10) and the burst crosses it by 2 units, so it confirms.
  const capped = (e: Ex): Ex => (e.id === 'base' || e.id === 'post' ? { ...e, capLimit: 10 } : e)
  const twin = verdict([...credit({}), s2].map(capped), cite)
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(twin.evidence?.violationKind, 'over_credit')
})

test('conserved_balance rejects readbacks whose windows overlap the burst (completion-ordered seq)', () => {
  // Burst A = [0, 100] commits at 90, B = [10, 200] commits at 190. The post readback is sent at 150, served before B
  // commits, and completes at 210 (seq after B).
  const burst = { b1: { at: [0, 100] }, b2: { at: [10, 200] } } as const
  const midPost = verdict(
    rest({ ...burst, base: { at: [-50, -40] }, post: { at: [150, 210] } }),
    CITE,
  )
  assert.equal(midPost.confirmed, false, 'a mid-burst post readback must not confirm under_debit')
  assert.match(midPost.reason, /end before \/ start after every burst exchange window/)
  // Mirror: a baseline served after A commits but completing before A's response.
  const midBase = rest({
    ...burst,
    base: { at: [95, 98], balance: 90 },
    post: { at: [300, 310], balance: 80 },
    spre: { balance: 80 },
    spost: { balance: 70 },
  })
  assert.equal(verdict(midBase, CITE).confirmed, false)
  const twin = verdict(rest({ ...burst, base: { at: [-50, -40] }, post: { at: [250, 260] } }), CITE)
  assert.equal(twin.confirmed, true, twin.reason)
})

test('conserved_balance rejects a writer between the post readback and a refused serial pre-readback', () => {
  // No request amount: the burst unit debit comes from the serial delta. A refused (non-2xx) serial pre-readback is
  // unmeasured, so the serial delta runs from the post readback; a writer in that gap must veto, not inflate it.
  const SKU = JSON.stringify({ sku: 'gift' })
  const sku = { body: SKU }
  const refused = { status: 503, balance: undefined }
  const gap: Ex = { id: 'gap', kind: 'write', body: SKU, at: [320, 330] }
  // Correct server: 100 -> 80 (both acked purchases of 10), gap purchase 80 -> 70, serial 70 -> 60.
  const fp = rest(
    { b1: sku, b2: sku, s1: sku, post: { balance: 80 }, spre: refused, spost: { balance: 60 } },
    [gap],
  )
  const v = verdict(fp, CITE)
  assert.equal(v.confirmed, false, 'a gap writer must not inflate the serial-derived burst debit')
  assert.match(v.reason, /Exchange gap may change the balance inside a measured readback window/)
  // Clean twin: a lost update (100 -> 90) with the same refused serial pre-readback still confirms from the post readback.
  const twin = verdict(
    rest({ b1: sku, b2: sku, s1: sku, spre: refused, spost: { balance: 80 } }),
    CITE,
  )
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(twin.evidence?.violationKind, 'under_debit')
  assert.equal(twin.evidence?.serialDebitObserved, 10)
})

test('conserved_balance rejects a serial-derived unit debit that a non-2xx serial writer inflates', () => {
  // No request amount: the burst unit debit comes from the serial delta. A cited non-2xx serial writer may still
  // commit, so the serial delta is not attributable to the 2xx serial mutations alone.
  const sku = { body: JSON.stringify({ sku: 'gift' }) }
  const s2: Ex = { id: 's2', kind: 'write', ...sku, at: [520, 530], status: 500 }
  const cite = { ...CITE, serialExchangeIds: ['s1', 's2'] }
  // Correct server: 100 -> 80 (both acked purchases of 10); serial 2xx and the committed 500 each debit 10: 80 -> 60.
  const fp = rest({ b1: sku, b2: sku, s1: sku, post: { balance: 80 }, spost: { balance: 60 } }, [
    s2,
  ])
  const v = verdict(fp, cite)
  assert.equal(v.confirmed, false, 'a non-2xx serial writer must not inflate the burst unit debit')
  // Clean twin: the same lost update (100 -> 90) with an all-2xx serial control still confirms.
  const twin = verdict(rest({ b1: sku, b2: sku, s1: sku }), CITE)
  assert.equal(twin.confirmed, true, twin.reason)
  assert.equal(twin.evidence?.violationKind, 'under_debit')
})

test('conserved_balance rejects a recorded-amount serial control that a non-2xx serial writer calibrates', () => {
  // Burst requests record amount 10, so expectedBurstDebit comes from the bodies; the serial control check alone binds
  // amount to debit. A correct server debits 5 per request (100 -> 90); a cited serial 500 that still commits supplies
  // the missing 5 (90 -> 85 -> 80), so the serial delta matches the 2xx serial amount.
  const s2: Ex = { id: 's2', kind: 'write', body: W10, at: [520, 530], status: 500 }
  const cite = { ...CITE, serialExchangeIds: ['s1', 's2'] }
  const fp = verdict(rest({ spost: { balance: 80 } }, [s2]), cite)
  assert.equal(fp.confirmed, false, 'a non-2xx serial writer must not calibrate the serial control')
  // The same honest server with an all-2xx serial control is a serial under-debit.
  assert.match(
    verdict(rest({ spost: { balance: 85 } }), CITE).reason,
    /Serial control under-debited/,
  )
  // Clean twin: the lost update (100 -> 90) with an all-2xx serial control debiting 10 still confirms.
  assert.equal(verdict(rest(), CITE).evidence?.violationKind, 'under_debit')
})
