/**
 * BH61 economic_conservation readback object binding (adapter boundary):
 *  1. over_refund reads the order's own refund total from a baseline and a final read, and only where every exchange
 *     between them addresses the concrete object they read (c60-7638b12f54: no echoed refund amount is ever summed).
 *  2. A conserving benign control counts only when the readbacks around it are the final readback's exact read and
 *     observe the control's object whenever they observe a probe's (an aggregate read observes every object).
 * Clean twins (refunds on the readback order, a control on the readback wallet, an aggregate balance read) still pass.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  deriveBalanceConservationOperands,
  hydrateV8OracleInput,
  toOracleRecord,
  type HydratableEntry,
} from '../src/server/v8-oracle-hydrate.ts'

const SIG = 'host-sig-bh61-econ-binding'
let seq = 0
function entry(
  id: string,
  arm: 'control' | 'probe',
  method: string,
  pq: string,
  json: unknown,
  req?: unknown,
): HydratableEntry {
  seq += 1
  return {
    exchangeId: id,
    seq,
    timestampMs: 1000 + seq * 100,
    actorPersona: 'member_a',
    hostSignature: SIG,
    step: {
      arm,
      method,
      pathAndQuery: pq,
      route: pq,
      status: 200,
      json,
      body: JSON.stringify(json),
      actor: { handle: 'member_a', role: 'member', tenant: 'tenant-a', auth: 'bearer' },
      ...(req !== undefined ? { requestJson: req } : {}),
      requestHeaders: { authorization: 'Bearer member-a' },
    },
  }
}
const index = (es: HydratableEntry[]) => ({ entriesById: new Map(es.map(e => [e.exchangeId, e])) })

function refunds(secondOrder: string, readback = '/v1/orders/ord_q7mx') {
  const base = entry('r-base', 'control', 'GET', readback, {
    paid_cents: 100,
    refunded_cents: 0,
    state: 'paid',
  })
  const a1 = entry(
    'r-a1',
    'probe',
    'POST',
    '/v1/orders/ord_q7mx/refund',
    { refund_id: 're_1', amount_cents: 60 },
    {},
  )
  const a2 = entry(
    'r-a2',
    'probe',
    'POST',
    `/v1/orders/${secondOrder}/refund`,
    { refund_id: 're_2', amount_cents: 60 },
    {},
  )
  const fin = entry('r-fin', 'control', 'GET', readback, {
    paid_cents: 100,
    refunded_cents: 120,
    state: 'part',
  })
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'over_refund',
      baselineReadback: 'r-base',
      actions: ['r-a1', 'r-a2'],
      finalReadback: 'r-fin',
    },
    index([base, a1, a2, fin]),
    SIG,
  )
}

test('over_refund: a refund on another order between the reads leaves the window unbound', () => {
  const out = refunds('ord_k2vz')
  assert.equal(out.paidAmount, undefined)
  assert.equal(out.refundedAmounts, undefined)
})

test('over_refund clean twin: refunds on the readback order bind its own refund total', () => {
  assert.deepEqual(refunds('ord_q7mx').refundedAmounts, [120])
})

test('over_refund: a parent collection or query readback binds no refund, even on the order it names', () => {
  assert.equal(refunds('ord_k2vz', '/v1/orders?id=ord_q7mx').refundedAmounts, undefined)
  assert.equal(refunds('ord_q7mx', '/v1/orders?id=ord_q7mx').refundedAmounts, undefined)
  assert.equal(refunds('ord_q7mx', '/v1/orders').refundedAmounts, undefined)
})

test('over_refund: a refund on a sub-object nested past the readback order never sums against it', () => {
  assert.equal(refunds('ord_q7mx/reorders/42').refundedAmounts, undefined)
})

function echoedRefunds(readback: string, first: string, second: string) {
  const order = (id: string, state: string, refunded_cents: number) =>
    entry(id, 'control', 'GET', readback, { id: '1001', paid_cents: 100, refunded_cents, state })
  const refund = (id: string, pq: string) =>
    entry(
      id,
      'probe',
      'POST',
      pq,
      { amount_cents: 60, id: '1001', order_id: '1001', refund_id: `re_${id}` },
      { amount: 60 },
    )
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'over_refund',
      baselineReadback: 's-base',
      actions: ['s-a1', 's-a2'],
      finalReadback: 's-fin',
    },
    index([
      order('s-base', 'paid', 0),
      refund('s-a1', first),
      refund('s-a2', second),
      order('s-fin', 'part', 120),
    ]),
    SIG,
  ).refundedAmounts
}

test('over_refund: the same id under another parent scope or collection never sums against the readback order', () => {
  const store = '/v1/stores/sto_m4kx/orders/1001'
  assert.equal(
    echoedRefunds(store, `${store}/refund`, '/v1/stores/sto_p9wr/orders/1001/refund'),
    undefined,
  )
  assert.equal(
    echoedRefunds('/v1/orders/1001', '/v1/orders/1001/refund', '/v1/invoices/1001/refund'),
    undefined,
  )
  const short = '/v1/stores/12/orders/1001'
  assert.equal(
    echoedRefunds(short, `${short}/refund`, '/v1/stores/34/orders/1001/refund'),
    undefined,
  )
})

function scopedRefunds(o: {
  rb?: string
  a2?: string
  rbHdr?: Record<string, string>
  a2Hdr?: Record<string, string>
  a2Body?: unknown
  a2Actor?: string
}) {
  const rb = o.rb ?? '/v1/orders/ord_Q7mxK2'
  const hdr = (e: HydratableEntry, h?: Record<string, string>) =>
    h ? { ...e, step: { ...e.step, requestHeaders: { ...e.step.requestHeaders, ...h } } } : e
  const order = (id: string, state: string, refunded_cents: number) =>
    hdr(entry(id, 'control', 'GET', rb, { paid_cents: 100, refunded_cents, state }), o.rbHdr)
  const [path, query] = rb.split('?')
  const refundOf = `${path}/refund${query ? `?${query}` : ''}`
  const base = order('h-base', 'paid', 0)
  const a1 = hdr(
    entry('h-a1', 'probe', 'POST', refundOf, { refund_id: 're_1', amount_cents: 60 }, {}),
    o.rbHdr,
  )
  const a2 = hdr(
    entry(
      'h-a2',
      'probe',
      'POST',
      o.a2 ?? refundOf,
      { refund_id: 're_2', amount_cents: 60 },
      o.a2Body ?? {},
    ),
    o.a2Hdr ?? o.rbHdr,
  )
  if (o.a2Actor) a2.step.actor = { ...a2.step.actor, handle: o.a2Actor }
  const fin = order('h-fin', 'part', 120)
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'over_refund',
      baselineReadback: 'h-base',
      actions: ['h-a1', 'h-a2'],
      finalReadback: 'h-fin',
    },
    index([base, a1, a2, fin]),
    SIG,
  ).refundedAmounts
}

test('over_refund: an order of another scope by query, header or body, or whose id differs only in case, never sums', () => {
  assert.equal(scopedRefunds({ a2: '/v1/orders/ord_q7MXk2/refund' }), undefined)
  assert.equal(
    scopedRefunds({
      rb: '/v1/orders/1001?store=sto_m4kx',
      a2: '/v1/orders/1001/refund?store=sto_p9wr',
    }),
    undefined,
  )
  assert.equal(
    scopedRefunds({ rbHdr: { 'x-store-id': 'sto_m4kx' }, a2Hdr: { 'x-store-id': 'sto_p9wr' } }),
    undefined,
  )
  assert.equal(scopedRefunds({ a2Body: { amount: 60, store_id: 'sto_p9wr' } }), undefined)
})

test('over_refund: a slug, short-number, cookie or credential scope, a body slug, a nested body or another actor never binds', () => {
  assert.equal(
    scopedRefunds({ rbHdr: { 'x-store-id': 'acme' }, a2Hdr: { 'x-store-id': 'globex' } }),
    undefined,
  )
  assert.equal(
    scopedRefunds({ rbHdr: { 'x-store-id': '7' }, a2Hdr: { 'x-store-id': '9' } }),
    undefined,
  )
  assert.equal(scopedRefunds({ rbHdr: { 'x-store-id': 'acme' }, a2Hdr: {} }), undefined)
  assert.equal(scopedRefunds({ a2Body: { amount: 60, store: 'globex' } }), undefined)
  assert.equal(scopedRefunds({ a2Body: { amount: 60, store: { globex: true } } }), undefined)
  assert.equal(scopedRefunds({ a2Actor: 'member_b' }), undefined)
  // C60: a repeated query key has no single reading, so the readbacks never pair and no refund sums at all
  const dup = '/v1/orders/1001?store=sto_m4kx&store=sto_p9wr'
  assert.equal(
    scopedRefunds({ rb: dup, a2: '/v1/orders/1001/refund?store=sto_p9wr&store=sto_m4kx' }),
    undefined,
  )
  assert.equal(scopedRefunds({ a2Hdr: { forwarded: 'host=shop-p9wr.example' } }), undefined)
  const ref = '/v1/orders/1001?ref=globex'
  assert.equal(scopedRefunds({ rb: ref, a2Body: { amount: 60, store: 'globex' } }), undefined)
  assert.equal(
    scopedRefunds({ rb: '/v1/users/usr_p3kq/orders/1001', a2Body: { owner: 'usr_p3kq' } }),
    undefined,
  )
  assert.equal(scopedRefunds({ a2Body: 'store=globex&amount=60' }), undefined)
  const multipart =
    '--kovoB\r\nContent-Disposition: form-data; name="store"\r\n\r\nglobex\r\n--kovoB--\r\n'
  const junk = `/v1/orders/1001?${new URLSearchParams(multipart).toString()}`
  const mp = { 'content-type': 'multipart/form-data; boundary=kovoB' }
  assert.equal(scopedRefunds({ rb: junk, a2Body: multipart, a2Hdr: mp }), undefined)
  assert.equal(scopedRefunds({ a2Body: { amount: 60, store: null } }), undefined)
  assert.equal(scopedRefunds({ a2Body: { amount: 60, order_id: 'ord_Q7mxK2' } }), undefined)
  const same = '/v1/orders/1001?store=globex'
  assert.equal(scopedRefunds({ rb: same, a2Body: { amount: 60, store: 'globex' } }), undefined)
  const both = '/v1/orders/1001?store=sto_m4kx&store=sto_p9wr'
  const formHdr = { 'content-type': 'application/x-www-form-urlencoded' }
  assert.equal(
    scopedRefunds({ rb: both, a2Body: 'amount=60&store=sto_p9wr', a2Hdr: formHdr }),
    undefined,
  )
  assert.equal(scopedRefunds({ a2: '/v1/orders/ord_Q7mxK2/refund;store=globex' }), undefined)
  assert.equal(scopedRefunds({ a2: '/v1/orders/ord_Q7mxK2/..%2Ford_k2vz%2Frefund' }), undefined)
  assert.equal(scopedRefunds({ a2Hdr: { authorization: 'Bearer tok_9f8e7d6c' } }), undefined)
  assert.equal(
    scopedRefunds({ rbHdr: { cookie: 'store=sto_m4kx' }, a2Hdr: { cookie: 'store=sto_p9wr' } }),
    undefined,
  )
})

test('over_refund clean twins: the same scope by query or header, an anti-forgery token and a numeric form body still bind', () => {
  const form = { 'content-type': 'application/x-www-form-urlencoded' }
  assert.deepEqual(scopedRefunds({ a2Body: 'amount=60', a2Hdr: form }), [120])
  assert.deepEqual(scopedRefunds({}), [120])
  assert.deepEqual(scopedRefunds({ rb: '/v1/orders/1001?store=sto_m4kx' }), [120])
  assert.deepEqual(scopedRefunds({ rbHdr: { 'x-store-id': 'sto_m4kx' } }), [120])
  assert.deepEqual(scopedRefunds({ a2Hdr: { 'x-csrf-token': 'csrf_9f8e7d6c' } }), [120])
})

test('over_refund clean twin: echoed refunds on the readback order itself all count', () => {
  const store = '/v1/stores/sto_m4kx/orders/1001'
  assert.deepEqual(echoedRefunds(store, `${store}/refund`, `${store}/refund`), [120])
})
function refundsUnder(prefix: string, readback: string, second = 'ord_k2vz') {
  const read = (id: string, refunded_cents: number) =>
    entry(id, 'control', 'GET', readback, { paid_cents: 100, refunded_cents })
  const base = read('n-base', 0)
  const a1 = entry(
    'n-a1',
    'probe',
    'POST',
    `${prefix}/ord_q7mx/refund`,
    { refund_id: 're_1', amount_cents: 60 },
    {},
  )
  const a2 = entry(
    'n-a2',
    'probe',
    'POST',
    `${prefix}/${second}/refund`,
    { refund_id: 're_2', amount_cents: 60 },
    {},
  )
  const fin = read('n-fin', 120)
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'over_refund',
      baselineReadback: 'n-base',
      actions: ['n-a1', 'n-a2'],
      finalReadback: 'n-fin',
    },
    index([base, a1, a2, fin]),
    SIG,
  )
}

function conservingControl(o: {
  ctl: string
  reads: string
  final?: string
  probe?: string
  ctlBody?: unknown
  mid?: number
  deposit?: string
  ctlOrigin?: string
  preDeposit?: boolean | number | { pq: string; json: unknown; req?: unknown; method?: string }
  ctlHdr?: Record<string, string>
  baseHdr?: Record<string, string>
  switchMethod?: string
  switchListed?: boolean
}) {
  const rb = (id: string, pq: string, balance: number) =>
    entry(id, 'control', 'GET', pq, { tenant: 'tenant-a', balance })
  const pre = o.preDeposit
    ? [
        entry(
          'w-pre',
          'control',
          'POST',
          `${o.reads}/deposits`,
          { status: 'pending', amount: 10 },
          { amount: 10 },
        ),
      ]
    : []
  if (typeof o.preDeposit === 'number') pre[0]!.step.status = o.preDeposit
  if (typeof o.preDeposit === 'object') {
    const { pq, json, req, method = 'POST' } = o.preDeposit
    pre[0]!.step = {
      ...pre[0]!.step,
      method,
      pathAndQuery: pq,
      route: pq,
      json,
      body: JSON.stringify(json),
      requestJson: req,
    }
  }
  const base = rb('w-base', o.reads, 100)
  const ctl = entry(
    'w-ctl',
    'control',
    'POST',
    `${o.ctl}/redeem`,
    { status: 'ok' },
    o.ctlBody ?? { code: 'A' },
  )
  const dep = o.deposit
    ? [
        entry(
          'w-dep',
          'control',
          'POST',
          o.deposit,
          { status: 'settled', amount: 10 },
          { amount: 10 },
        ),
      ]
    : []
  const mid = rb('w-mid', o.reads, o.mid ?? 100)
  const alt = o.baseHdr ? rb('w-alt', o.reads, 100) : mid
  const sw = o.switchMethod
    ? [
        entry(
          'w-sw',
          'control',
          o.switchMethod,
          '/v1/session/account',
          { ok: true },
          { account: 'acct_p9wr' },
        ),
      ]
    : []
  if (o.baseHdr) alt.step.requestHeaders = { ...alt.step.requestHeaders, ...o.baseHdr }
  const probe = entry(
    'w-p',
    'probe',
    'POST',
    `${o.probe ?? '/v1/wallets/wal_a417c2'}/redeem`,
    { status: 'ok' },
    {
      code: 'B',
    },
  )
  const fin = rb('w-fin', o.final ?? o.reads, (o.mid ?? 100) + 10)
  if (o.ctlOrigin) for (const e of [base, ctl, mid]) e.origin = o.ctlOrigin
  if (o.ctlHdr) ctl.step.requestHeaders = { ...ctl.step.requestHeaders, ...o.ctlHdr }
  const all = index([...pre, base, ctl, ...dep, mid, alt, ...sw, probe, fin]).entriesById
  const toRecord = (e: HydratableEntry) => toOracleRecord(e, SIG)
  return deriveBalanceConservationOperands({
    baseRec: toRecord(alt),
    finRec: toRecord(fin),
    actRecs: [...(o.switchListed ? sw : []), probe].map(toRecord),
    entriesById: all,
    tolerance: 1e-6,
    toRecord,
  })
}

test('balance_minting: reads of the probe wallet never verify a control on another wallet', () => {
  const res = conservingControl({ ctl: '/v1/wallets/wal_b9e15d', reads: '/v1/wallets/wal_a417c2' })
  assert.equal(res.ok, false, res.reason)
  assert.equal(res.reason, 'unproven_single_capture_without_multiplicity_or_conserving_control')
})

test('balance_minting: reads of a third wallet never verify a control (not the final readback request)', () => {
  const res = conservingControl({
    ctl: '/v1/wallets/wal_b9e15d',
    reads: '/v1/wallets/wal_c30d8e',
    final: '/v1/wallets/wal_a417c2',
  })
  assert.equal(res.ok, false, res.reason)
})

test('balance_minting: query reads naming the probe wallet never verify a control on another wallet', () => {
  const res = conservingControl({
    ctl: '/v1/wallets/wal_b9e15d',
    reads: '/v1/wallets?wallet=wal_a417c2',
  })
  assert.equal(res.ok, false, res.reason)
  const same = conservingControl({
    ctl: '/v1/wallets/wal_a417c2',
    reads: '/v1/wallets?wallet=wal_a417c2',
  })
  assert.equal(same.ok, false, 'a query read fails closed even on the control wallet')
})

test('balance_minting: a batch read naming the control and probe wallets never verifies the control', () => {
  const res = conservingControl({
    ctl: '/v1/wallets/wal_b9e15d',
    reads: '/v1/wallets?wallet=wal_a417c2&wallet=wal_b9e15d',
  })
  assert.equal(res.ok, false, res.reason)
})

test('over_refund: a batch readback naming two orders binds no refund', () => {
  assert.equal(refunds('ord_k2vz', '/v1/orders?id=ord_q7mx&id=ord_k2vz').refundedAmounts, undefined)
})

test('over_refund: a shared parent-scope id never binds a refund on another object', () => {
  const out = refundsUnder('/v1/stores/sto_m4kx/orders', '/v1/stores/sto_m4kx/orders/ord_q7mx')
  assert.equal(out.refundedAmounts, undefined)
  const own = refundsUnder(
    '/v1/stores/sto_m4kx/orders',
    '/v1/stores/sto_m4kx/orders/ord_q7mx',
    'ord_q7mx',
  )
  assert.deepEqual(own.refundedAmounts, [120], 'TP twin: both refunds on the order that is read')
  const query = refundsUnder('/v1/stores/sto_m4kx/orders', '/v1/stores/sto_m4kx/orders?id=ord_q7mx')
  assert.equal(query.refundedAmounts, undefined)
})

test('balance_minting: a user-scoped aggregate read never measures a control on another wallet', () => {
  const res = conservingControl({
    ctl: '/v1/users/usr_p3kq/wallets/wal_b9e15d',
    reads: '/v1/users/usr_p3kq/balance',
    probe: '/v1/users/usr_p3kq/wallets/wal_a417c2',
  })
  assert.equal(res.ok, false, res.reason)
  const other = conservingControl({
    ctl: '/v1/users/usr_x9wq/wallets/wal_b9e15d',
    reads: '/v1/users/usr_p3kq/balance',
    probe: '/v1/users/usr_p3kq/wallets/wal_a417c2',
  })
  assert.equal(other.ok, false, other.reason)
})

test('balance_minting: a read whose query the parser cannot classify is never an aggregate read', () => {
  const res = conservingControl({
    ctl: '/v1/wallets/wal_b9e15d',
    reads: '/v1/wallets?ids=wal_a417c2,wal_c30d8e',
  })
  assert.equal(res.ok, false, res.reason)
})

test('balance_minting clean twin: a control on the readback wallet, or an aggregate that saw its credit, verifies', () => {
  const same = conservingControl({
    ctl: '/v1/wallets/wal_a417c2',
    reads: '/v1/wallets/wal_a417c2',
    ctlBody: { code: 'A', amountCents: 10 },
    mid: 110,
  })
  assert.equal(same.reason, 'conserving_benign_control_verified')
  const scoped = conservingControl({
    ctl: '/v1/users/usr_p3kq/wallets/wal_a417c2',
    reads: '/v1/users/usr_p3kq/wallets/wal_a417c2',
    probe: '/v1/users/usr_p3kq/wallets/wal_a417c2',
    ctlBody: { code: 'A', amountCents: 10 },
    mid: 110,
  })
  assert.equal(scoped.reason, 'conserving_benign_control_verified')
  const aggregate = conservingControl({ ctl: '/v1/wallets/wal_b9e15d', reads: '/v1/balance' })
  assert.equal(
    aggregate.ok,
    false,
    'a gift onto another wallet leaves the account aggregate unchanged',
  )
  const landed = conservingControl({
    ctl: '/v1/wallets/wal_b9e15d',
    reads: '/v1/balance',
    ctlBody: { code: 'A', amountCents: 10 },
    mid: 110,
  })
  assert.equal(
    landed.reason,
    'conserving_benign_control_verified',
    'the aggregate saw the credit land',
  )
})

test('balance_minting: an alias read never measures a control whose request names another wallet', () => {
  const res = conservingControl({
    ctl: '/v1/coupons/cpn_r8tq',
    reads: '/v1/wallets/default',
    probe: '/v1/coupons/cpn_m2xk',
    ctlBody: { code: 'OTHERFIVE', wallet_id: 'wal_b9e15d' },
  })
  assert.equal(res.ok, false, res.reason)
  const twin = conservingControl({
    ctl: '/v1/coupons/cpn_r8tq',
    reads: '/v1/wallets/default',
    probe: '/v1/coupons/cpn_m2xk',
  })
  assert.equal(twin.ok, false, 'an alias read never names the credited object')
})

test('balance_minting: an account aggregate read never measures a control under another user', () => {
  const res = conservingControl({
    ctl: '/v1/users/usr_x9wq/wallets/wal_b9e15d',
    reads: '/v1/balance',
  })
  assert.equal(res.ok, false, res.reason)
})

test('balance_minting: a rise the control cannot have made never verifies it', () => {
  const deposit = conservingControl({
    ctl: '/v1/wallets/wal_b9e15d',
    reads: '/v1/balance',
    ctlBody: { code: 'A', amountCents: 10 },
    mid: 110,
    deposit: '/v1/wallets/wal_a417c2/deposits',
  })
  assert.equal(deposit.ok, false, `a deposit beside the control: ${deposit.reason}`)
  const other = conservingControl({
    ctl: '/v1/wallets/wal_b9e15d',
    reads: '/v1/wallets/wal_a417c2',
    ctlBody: { code: 'A', amountCents: 10 },
    mid: 110,
  })
  assert.equal(other.ok, false, `a rise on another wallet's read: ${other.reason}`)
})

test('balance_minting: a control whose credit never lands on its own wallet read never verifies', () => {
  for (const ctlBody of [
    { code: 'A' },
    { code: 'A', gift_to: 'bob@example.com' },
    { gift_to: { wal_x9wq2: true } },
  ]) {
    const res = conservingControl({
      ctl: '/v1/wallets/wal_a417c2',
      reads: '/v1/wallets/wal_a417c2',
      ctlBody,
    })
    assert.equal(res.ok, false, `delta 0 around ${JSON.stringify(ctlBody)}: ${res.reason}`)
  }
})

test('balance_minting: control reads on another origin never verify the control', () => {
  const landed = {
    ctl: '/v1/wallets/wal_b9e15d',
    reads: '/v1/balance',
    ctlBody: { code: 'A', amountCents: 10 },
    mid: 110,
  }
  assert.equal(conservingControl(landed).reason, 'conserving_benign_control_verified')
  const other = conservingControl({ ...landed, ctlOrigin: 'https://globex.shop.test' })
  assert.equal(other.ok, false, other.reason)
})

test('balance_minting: a credit sent before the reads that lands between them never verifies a control', () => {
  const gift = {
    ctl: '/v1/wallets/wal_a417c2',
    reads: '/v1/wallets/wal_a417c2',
    ctlBody: { code: 'A', amountCents: 10, gift_to: 'wal_x9wq2' },
    mid: 110,
  }
  const late = conservingControl({ ...gift, preDeposit: true })
  assert.equal(late.ok, false, `the earlier deposit explains the rise: ${late.reason}`)
  const pending = conservingControl({ ...gift, preDeposit: 303 })
  assert.equal(pending.ok, false, `a non-2xx earlier deposit counts too: ${pending.reason}`)
  const dep = '/v1/wallets/wal_a417c2/deposits'
  for (const shape of [
    { pq: dep, json: { status: 'pending', amount: '10.00' }, req: { code: 'T' } },
    { pq: dep, json: { data: { a: { b: { c: { d: { amount: 10 } } } } } }, req: { code: 'T' } },
    { pq: `${dep}?amount=10`, json: { status: 'pending' } },
    {
      pq: '/graphql',
      json: { ok: true },
      req: { query: 'mutation { deposit(amount: 10) { ok } }' },
    },
    { pq: dep, json: { status: 'pending' }, req: { deposits: [{ amount: 5 }, { amount: 5 }] } },
  ])
    assert.equal(conservingControl({ ...gift, preDeposit: shape }).ok, false, JSON.stringify(shape))
  const read = { pq: '/v1/promotions', json: { items: [] }, method: 'GET' }
  assert.equal(conservingControl({ ...gift, preDeposit: read }).ok, false, 'any earlier exchange')
  const again = {
    pq: '/v1/wallets/wal_a417c2',
    json: { tenant: 'tenant-a', balance: 100 },
    method: 'GET',
  }
  const twin = conservingControl({ ...gift, preDeposit: again })
  assert.equal(
    twin.reason,
    'conserving_benign_control_verified',
    'an earlier exact read of the balance',
  )
  const scoped = conservingControl({ ...gift, ctlHdr: { 'stripe-account': 'acct_p9wr' } })
  assert.equal(scoped.ok, false, `a control in another header scope: ${scoped.reason}`)
  assert.equal(conservingControl(gift).reason, 'conserving_benign_control_verified')
})

function refundsAround(between: (n: string) => HydratableEntry, order = '/v1/orders/ord_q7mx') {
  const read = (id: string, refunded_cents: number) =>
    entry(id, 'control', 'GET', order, { paid_cents: 100, refunded_cents })
  const base = read('x-base', 0)
  const a1 = entry(
    'x-a1',
    'probe',
    'POST',
    `${order}/refund`,
    { refund_id: 're_1', amount_cents: 60 },
    {},
  )
  const mid = between('x-mid')
  const a2 = entry(
    'x-a2',
    'probe',
    'POST',
    `${order}/refund`,
    { refund_id: 're_2', amount_cents: 60 },
    {},
  )
  const fin = read('x-fin', 120)
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'over_refund',
      baselineReadback: 'x-base',
      actions: ['x-a1', 'x-a2'],
      finalReadback: 'x-fin',
    },
    index([base, a1, mid, a2, fin]),
    SIG,
  ).refundedAmounts
}

test('over_refund: a scope switched between the reads by another exchange binds no refund', () => {
  const put = (n: string) =>
    entry(n, 'control', 'PUT', '/v1/session/store', { ok: true }, { store: 'sto_p9wr' })
  assert.equal(refundsAround(put), undefined)
  const get = (n: string) => entry(n, 'control', 'GET', '/v1/stores/sto_p9wr/switch', { ok: 1 })
  assert.equal(refundsAround(get), undefined)
  const failed = (n: string) => ({ ...put(n), step: { ...put(n).step, status: 409 } })
  assert.equal(refundsAround(failed), undefined, 'any status counts')
})

test('over_refund clean twin: a readback-exact read between the refunds keeps both bound', () => {
  const read = (n: string) =>
    entry(n, 'control', 'GET', '/v1/orders/ord_q7mx', { paid_cents: 100, state: 'part' })
  assert.deepEqual(refundsAround(read), [120])
})

test('over_refund: a vendor, negotiation or content-named header scope, or a digit-bearing sub-id, never binds', () => {
  const hdr = (name: string) => ({ rbHdr: { [name]: 'sto_m4kx' }, a2Hdr: { [name]: 'sto_p9wr' } })
  for (const name of ['stripe-account', 'accept-language', 'content-store', 'sec-store'])
    assert.equal(scopedRefunds(hdr(name)), undefined, name)
  assert.equal(refunds('ord_q7mx/42').refundedAmounts, undefined)
  const typed = { a2Hdr: { authorization: 'Bearer member-a', 'content-type': 'application/json' } }
  assert.deepEqual(scopedRefunds(typed), [120], 'a framing header is no scope')
})

test('balance_minting: a baseline read in another account scope never pairs with a verified control', () => {
  const landed = {
    ctl: '/v1/wallets/wal_a417c2',
    reads: '/v1/wallets/wal_a417c2',
    ctlBody: { code: 'A', amountCents: 10 },
    mid: 110,
  }
  const other = conservingControl({ ...landed, baseHdr: { 'x-account-id': 'acct_m4kx' } })
  assert.equal(other.ok, false, other.reason)
  assert.equal(conservingControl(landed).reason, 'conserving_benign_control_verified')
})

function pairedRefunds(o: { baseHdr?: Record<string, string>; rbBody?: unknown }) {
  const read = (n: string, json: unknown, h?: Record<string, string>) => {
    const e = entry(n, 'control', 'GET', '/v1/orders/1001', json, o.rbBody)
    if (h) e.step.requestHeaders = { ...e.step.requestHeaders, ...h }
    return e
  }
  const base = read('p-base', { paid_cents: 100, refunded_cents: 0, state: 'paid' }, o.baseHdr)
  const a1 = entry(
    'p-a1',
    'probe',
    'POST',
    '/v1/orders/1001/refund',
    { refund_id: 're_1', amount_cents: 60 },
    {},
  )
  const a2 = entry(
    'p-a2',
    'probe',
    'POST',
    '/v1/orders/1001/refund',
    { refund_id: 're_2', amount_cents: 60 },
    {},
  )
  const fin = read('p-fin', { paid_cents: 100, state: 'part', refunded_cents: 120 })
  return hydrateV8OracleInput(
    'economic_conservation',
    {
      equation: 'over_refund',
      baselineReadback: 'p-base',
      actions: ['p-a1', 'p-a2'],
      finalReadback: 'p-fin',
    },
    index([base, a1, a2, fin]),
    SIG,
  )
}

test('over_refund: a baseline in another scope, or readbacks selecting a store by body, hydrate nothing', () => {
  const other = pairedRefunds({ baseHdr: { 'x-store-id': 'sto_m4kx' } })
  assert.equal(other.paidAmount, undefined, 'no paid amount from an unpaired baseline')
  assert.equal(other.refundedAmounts, undefined, 'no fallback to the final refund total')
  const body = pairedRefunds({ rbBody: { store: 'sto_m4kx' } })
  assert.equal(body.refundedAmounts, undefined)
  const twin = pairedRefunds({})
  assert.equal(twin.paidAmount, 100)
  assert.deepEqual(twin.refundedAmounts, [120])
})

test('over_refund: a content-type parameter is a scope; a bare or charset content-type is framing', () => {
  const ct = (v: string) =>
    scopedRefunds({ a2Hdr: { authorization: 'Bearer member-a', 'content-type': v } })
  assert.equal(ct('application/json; store=sto_p9wr'), undefined)
  assert.deepEqual(ct('application/json; charset=utf-8'), [120])
})

test('over_refund: a request target carrying a fragment addresses no object', () => {
  assert.equal(scopedRefunds({ a2: '/v1/orders/ord_Q7mxK2/refund#?store=sto_p9wr' }), undefined)
  assert.equal(
    scopedRefunds({ a2: '/v1/orders/ord_Q7mxK2/refund#/../../ord_k2vz/refund' }),
    undefined,
  )
  assert.equal(scopedRefunds({ rb: '/v1/orders/ord_Q7mxK2#x' }), undefined)
})

test('balance_minting: a session switch between a verified control and the final read never verifies it', () => {
  const landed = {
    ctl: '/v1/wallets/wal_a417c2',
    reads: '/v1/wallets/wal_a417c2',
    ctlBody: { code: 'A', amountCents: 10 },
    mid: 110,
  }
  for (const switchMethod of ['PUT', 'GET']) {
    const res = conservingControl({ ...landed, switchMethod })
    assert.equal(res.ok, false, `${switchMethod} switch: ${res.reason}`)
  }
  const listed = conservingControl({ ...landed, switchMethod: 'PUT', switchListed: true })
  assert.equal(listed.ok, false, `a listed switch is no balance action: ${listed.reason}`)
  assert.equal(conservingControl(landed).reason, 'conserving_benign_control_verified')
})

test('balance_minting: a duplicate-credit license never pairs a baseline and final read in two account scopes', () => {
  const run = (baseAccount: string) => {
    const base = entry('d-base', 'control', 'GET', '/v1/balance', { balance: 100 })
    base.step.requestHeaders = { ...base.step.requestHeaders, 'x-account-id': baseAccount }
    const acts = [1, 2].map(n =>
      entry(
        `d-p${n}`,
        'probe',
        'POST',
        '/v1/redeem',
        { id: 'cpn_k4', status: 'ok' },
        { code: 'K' },
      ),
    )
    for (const a of acts)
      a.step.requestHeaders = { ...a.step.requestHeaders, 'x-account-id': 'acct_q7m2' }
    const fin = entry('d-fin', 'control', 'GET', '/v1/balance', { balance: 120 })
    fin.step.requestHeaders = { ...fin.step.requestHeaders, 'x-account-id': 'acct_q7m2' }
    const toRecord = (e: HydratableEntry) => toOracleRecord(e, SIG)
    return deriveBalanceConservationOperands({
      baseRec: toRecord(base),
      finRec: toRecord(fin),
      actRecs: acts.map(toRecord),
      entriesById: index([base, ...acts, fin]).entriesById,
      tolerance: 1e-6,
      toRecord,
    })
  }
  const crossed = run('acct_z4k9')
  assert.equal(crossed.ok, false, crossed.reason)
  const same = run('acct_q7m2')
  assert.equal(same.ok, true, same.reason)
})

test('balance_minting: an action after a verified control never selects another account by body or wallet', () => {
  const run = (probeBody: Record<string, unknown>, sw?: [string, Record<string, unknown>]) => {
    const w = '/v1/wallets/wal_a417c2'
    const rb = (id: string, balance: number) =>
      entry(id, 'control', 'GET', w, { tenant: 'tenant-a', balance })
    const base = rb('z-base', 100)
    const ctl = entry(
      'z-ctl',
      'control',
      'POST',
      `${w}/redeem`,
      { status: 'ok' },
      { code: 'A', amountCents: 10 },
    )
    const mid = rb('z-mid', 110)
    const swE = sw ? [entry('z-sw', 'probe', 'POST', sw[0], { ok: true }, sw[1])] : []
    const probe = entry('z-p', 'probe', 'POST', `${w}/redeem`, { status: 'ok' }, probeBody)
    const fin = rb('z-fin', 400)
    const toRecord = (e: HydratableEntry) => toOracleRecord(e, SIG)
    return deriveBalanceConservationOperands({
      baseRec: toRecord(mid),
      finRec: toRecord(fin),
      actRecs: [...swE, probe].map(toRecord),
      entriesById: index([base, ctl, mid, ...swE, probe, fin]).entriesById,
      tolerance: 1e-6,
      toRecord,
    })
  }
  for (const [label, res] of [
    ['body account', run({ code: 'B', account: 'acct_p9wr' })],
    [
      'listed body switch on the read wallet',
      run({ code: 'B' }, ['/v1/wallets/wal_a417c2/switch', { account: 'acct_p9wr' }]),
    ],
    [
      'control operation on another wallet',
      run({ code: 'B' }, ['/v1/wallets/wal_p9wr0/redeem', { code: 'S' }]),
    ],
  ] as const)
    assert.equal(res.ok, false, `${label}: ${res.reason}`)
  assert.equal(run({ code: 'B', bonusMultiplier: 50 }).reason, 'conserving_benign_control_verified')
})

test('balance_minting: a form or bodiless control never admits a listed form switch to another account', () => {
  const run = (ctlBody: string | undefined, sw?: string) => {
    const w = '/v1/wallets/wal_a417c2'
    const at = (id: string, method: string, pq: string, json: unknown, req?: string) => {
      const e = entry(
        id,
        id === 'f-p' || id === 'f-sw' ? 'probe' : 'control',
        method,
        pq,
        json,
        req,
      )
      if (req !== undefined)
        e.step.requestHeaders = {
          ...e.step.requestHeaders,
          'content-type': 'application/x-www-form-urlencoded',
        }
      return e
    }
    const es = [
      at('f-base', 'GET', w, { balance: 100 }),
      at('f-ctl', 'POST', `${w}/redeem`, { status: 'ok', amount: 10 }, ctlBody),
      at('f-mid', 'GET', w, { balance: 110 }),
      ...(sw ? [at('f-sw', 'POST', `${w}/switch`, { ok: true }, sw)] : []),
      at('f-p', 'POST', `${w}/redeem`, { status: 'ok' }, ctlBody && 'code=B'),
      at('f-fin', 'GET', w, { balance: 400 }),
    ]
    const toRecord = (e: HydratableEntry) => toOracleRecord(e, SIG)
    return deriveBalanceConservationOperands({
      baseRec: toRecord(es[2]!),
      finRec: toRecord(es.at(-1)!),
      actRecs: es.filter(e => e.step.arm === 'probe').map(toRecord),
      entriesById: index(es).entriesById,
      tolerance: 1e-6,
      toRecord,
    })
  }
  for (const ctlBody of ['code=A', undefined]) {
    const res = run(ctlBody, 'account=acct_p9wr')
    assert.equal(res.ok, false, `${ctlBody ?? 'no body'}: ${res.reason}`)
    assert.equal(run(ctlBody).reason, 'conserving_benign_control_verified')
  }
  assert.equal(run('code=A', 'code=C').reason, 'conserving_benign_control_verified')
})

// c60-7638b12f54: a number in a refund body no longer has to be the echoed amount. Whatever payment it selects, the total
// comes from the order's own reads. A read that sends a number still selects its object by it, so it binds nothing.
test('over_refund: numbers and flags ride a refund body; a string selector or a read with a body does not', () => {
  const form = { 'content-type': 'application/x-www-form-urlencoded' }
  assert.deepEqual(scopedRefunds({ a2Body: { amount: 60, payment_id: 2002 } }), [120])
  assert.deepEqual(scopedRefunds({ a2Body: 'amount=60&payment_id=2002', a2Hdr: form }), [120])
  assert.equal(scopedRefunds({ a2Body: 'amount=60&payment_id=pay_9', a2Hdr: form }), undefined)
  assert.equal(pairedRefunds({ rbBody: { store: 7 } }).refundedAmounts, undefined)
  assert.deepEqual(scopedRefunds({ a2Body: { amount: 60, full: false } }), [120])
  assert.deepEqual(scopedRefunds({ a2Body: 'amount=60&notify=true', a2Hdr: form }), [120])
})
