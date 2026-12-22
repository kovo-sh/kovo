/**
 * BH82-NUMERIC-LEAF-OBJECT-BINDING: conserved_balance numeric fields bind by full JSON path. A nested leaf is never
 * aliased under its bare key, so the conserved pre and post (and the serial control reads) always measure the same
 * field on the same object, even when a sibling object carrying the same leaf name is null in one read.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  verifyReceipt,
  type ReceiptTranscriptEntry,
} from '../src/server/proof-receipt.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'
import { withHostCarrier } from './helpers/host-carrier.ts'

const ORIGIN = 'http://127.0.0.1:4500'
const FP_CASE = 'tests/parity/corpus/bh82-conserved-balance-sibling-leaf-object-swap-fp.json'
const TP_CASE = 'tests/parity/corpus/bh82-conserved-balance-sibling-leaf-under-debit-tp.json'

interface CorpusExchange {
  id: string
  arm: 'control' | 'probe'
  op?: string
  evidenceRole: string
  raceBatchId?: string
  method: string
  pathAndQuery: string
  requestJson?: unknown
  startedAtOffsetMs: number
  endedAtOffsetMs: number
  status: number
  body: string
}

const exchangesOf = (path: string): CorpusExchange[] =>
  (JSON.parse(readFileSync(path, 'utf8')) as { exchanges: CorpusExchange[] }).exchanges

/** Host stamping as the race runner records it (op, raceBatchId, host timestamps, seq). */
function verdict(exchanges: readonly CorpusExchange[]) {
  const entries: ReceiptTranscriptEntry[] = exchanges.map((ex, idx) => ({
    exchangeId: ex.id,
    seq: idx + 1,
    op: ex.op ?? 'http',
    origin: ORIGIN,
    startedAt: 1_000 + ex.startedAtOffsetMs,
    endedAt: 1_000 + ex.endedAtOffsetMs,
    evidenceRole: ex.evidenceRole,
    ...(ex.raceBatchId ? { raceBatchId: ex.raceBatchId } : {}),
    step: {
      id: ex.id,
      arm: ex.arm,
      method: ex.method,
      route: ex.pathAndQuery.split('?')[0]!,
      pathAndQuery: ex.pathAndQuery,
      status: ex.status,
      actor: {
        handle: 'member_a',
        role: 'member',
        tenant: 'tenant-a',
        auth: 'bearer',
        sameSite: null,
      },
      json: JSON.parse(ex.body) as unknown,
      body: ex.body,
      ...(ex.requestJson !== undefined ? { requestJson: ex.requestJson } : {}),
    },
  }))
  const receipt = buildProofReceipt({
    vulnClass: 'race_double_spend',
    target: { origin: ORIGIN, method: 'POST', pathAndQuery: '/api/account/debit' },
    exchangeIds: entries.map(e => e.exchangeId),
    claimedDelta:
      'Three acknowledged concurrent debits of 1 violated the conserved wallet balance.',
  })
  return verifyReceipt(receipt, { entries: entries.map(withHostCarrier) })
}

/** Replaces the response body of the named exchanges. */
const withBodies = (path: string, bodies: Record<string, unknown>): CorpusExchange[] =>
  exchangesOf(path).map(ex =>
    ex.id in bodies ? { ...ex, body: JSON.stringify(bodies[ex.id]) } : ex,
  )

test('conserved_balance never compares a nested leaf of one object against the same leaf name on a sibling object', () => {
  const v = verdict(exchangesOf(FP_CASE))
  assert.equal(
    v.confirmed,
    false,
    'a correctly serialized wallet must not confirm negative_balance',
  )
  assert.equal(v.rule, 'conserved_balance')
  assert.match(v.reason, /"wallet\.balance" \(100 -> 97/)
  // The mirrored walk order (sibling walked after the wallet) and a sibling present only in the baseline also stay bound.
  const later = verdict(
    withBodies(FP_CASE, { post_bal: { wallet: { balance: 97 }, hold: { balance: -3 } } }),
  )
  assert.equal(later.confirmed, false, later.reason)
  const baselineOnly = verdict(
    withBodies(FP_CASE, { baseline_bal: { hold: { balance: 500 }, wallet: { balance: 100 } } }),
  )
  assert.equal(baselineOnly.confirmed, false, baselineOnly.reason)
})

test('conserved_balance rejects every BH82 rejecting pin, including R3-05 review bypass variants', () => {
  for (const id of [
    'r305-bh82-deep-sibling-leaf-object-swap-fp',
    'r305-bh82-dotted-literal-key-path-collision-fp',
    'r305b-bh82-backslash-key-escape-collision-fp',
    'r305c-bh82-serial-case-variant-field-fp',
    'r305d-bh82-serial-flat-alias-shape-swap-fp',
  ]) {
    const v = verdict(exchangesOf(`tests/parity/corpus/${id}.json`))
    assert.equal(v.confirmed, false, `${id}: ${v.reason}`)
    assert.equal(v.rule, 'conserved_balance')
  }
  // The serial control reads the selected field by exact path: a case-variant member never stands in for it.
  const caseVariant = verdict(
    exchangesOf('tests/parity/corpus/r305c-bh82-serial-case-variant-field-fp.json'),
  )
  assert.match(
    caseVariant.reason,
    /Serial control readback is missing numeric field "wallet\.balance"/,
  )
  // Nor does a flat top-level member of the same leaf name when the serial readback changes object shape.
  const flatAlias = verdict(
    exchangesOf('tests/parity/corpus/r305d-bh82-serial-flat-alias-shape-swap-fp.json'),
  )
  assert.match(
    flatAlias.reason,
    /Serial control readback is missing numeric field "wallet\.balance"/,
  )
})

test('a literal dotted key never spells the same field path as nested members, within one read or across reads', () => {
  // Nested wallet.balance in the baseline, only a literal "wallet.balance" member after the burst.
  const crossRead = verdict(
    withBodies(FP_CASE, { post_bal: { hold: null, wallet: null, 'wallet.balance': -3 } }),
  )
  assert.equal(crossRead.confirmed, false, crossRead.reason)
  assert.doesNotMatch(crossRead.reason, /negative_balance/)
  // A literal dotted key read consistently is still its own conserved field.
  const literal = (n: number) => ({ 'wallet.balance': n })
  const v = verdict(
    withBodies(TP_CASE, {
      baseline_bal: literal(100),
      post_bal: literal(99),
      serial_pre: literal(99),
      serial_post: literal(98),
    }),
  )
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence?.violationKind, 'under_debit')
})

test('conserved_balance still confirms a genuine under-debit on the nested wallet field next to a sibling leaf', () => {
  const v = verdict(exchangesOf(TP_CASE))
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence?.violationKind, 'under_debit')
  assert.equal(v.evidence?.balanceField, 'wallet.balance')
  assert.equal(v.evidence?.actualBurstDebit, 1)
  assert.equal(v.evidence?.expectedBurstDebit, 3)
})

test('conserved_balance keeps flat top-level balance readbacks confirming', () => {
  const flat = (balance: number) => ({ balance })
  const v = verdict(
    withBodies(TP_CASE, {
      baseline_bal: flat(100),
      post_bal: flat(99),
      serial_pre: flat(99),
      serial_post: flat(98),
    }),
  )
  assert.equal(v.confirmed, true, v.reason)
  assert.equal(v.evidence?.balanceField, 'balance')
})

test('R3-05 review: an empty-string parent key never collides with top-level conserved balance paths', () => {
  const v = verdict(
    exchangesOf('tests/parity/corpus/r305-qa-a1a78da5d-neon-empty-key-path-collision-fp.json'),
  )
  assert.equal(v.confirmed, false, v.reason)
  assert.equal(v.rule, 'conserved_balance')
  assert.match(v.reason, /"balance" \(100 -> 97/)
  // Clean twin: a genuine under-debit on a balance nested under an empty-string key still binds consistently.
  const nestedEmpty = (balance: number) => ({ '': { balance } })
  const tp = verdict(
    withBodies(TP_CASE, {
      baseline_bal: nestedEmpty(100),
      post_bal: nestedEmpty(99),
      serial_pre: nestedEmpty(99),
      serial_post: nestedEmpty(98),
    }),
  )
  assert.equal(tp.confirmed, true, tp.reason)
  assert.equal(tp.evidence?.violationKind, 'under_debit')
  assert.equal(tp.evidence?.balanceField, '.balance')
})
