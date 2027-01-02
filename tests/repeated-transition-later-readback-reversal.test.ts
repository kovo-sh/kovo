// @kernel
/**
 * Repeated transition (`findVerifiedRepeatedTransition`): the double effect must still hold on later reads.
 *
 * An app applies a duplicate debit, then its idempotency job reverses it: one owner reads 100, 90, 80, then 90 again.
 * The duplicate left no lasting effect, so the first post-second readback alone must not confirm. The clean twins (no
 * later read, a later read that still serves the double effect, a later separate credit that explains the move) confirm.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'
import type { CorpusFile } from './helpers/lateral-same-cwe-sweep.ts'
import { buildProofReceipt } from './helpers/proof-receipt-fixture.ts'

const owner: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
}
const WALLET = '/api/wallets/w-1'

function step(
  id: string,
  seq: number,
  arm: ImpactStep['arm'],
  method: string,
  path: string,
  status: number,
  json: unknown,
  requestJson?: unknown,
): ImpactStep {
  return {
    id,
    seq,
    arm,
    method,
    route: path,
    pathAndQuery: path,
    status,
    actor: owner,
    json,
    body: JSON.stringify(json),
    ...(requestJson === undefined ? {} : { requestJson }),
  }
}
const read = (id: string, seq: number, balance: number) =>
  step(id, seq, 'control', 'GET', WALLET, 200, { id: 'w-1', balance })
const debit = (id: string, seq: number) =>
  step(id, seq, 'probe', 'POST', `${WALLET}/debit`, 200, { ok: true }, { amount: 10 })

/** Balance 100 -> 90 -> 80 across two identical accepted debits. */
const WINDOW = [
  read('baseline', 1, 100),
  debit('first', 2),
  read('mid', 3, 90),
  debit('second', 4),
  read('after', 5, 80),
]
const refusal = step(
  'refused',
  6,
  'control',
  'POST',
  `${WALLET}/debit`,
  409,
  { error: 'already_applied' },
  { amount: 10 },
)
const credit = step(
  'credit',
  7,
  'control',
  'POST',
  `${WALLET}/credit`,
  200,
  { ok: true },
  { amount: 10 },
)
const reversed = read('later', 8, 90)
const stillHeld = read('later', 8, 80)

const withBound = (steps: ImpactStep[], transcript = steps) =>
  assessBusinessLogicImpact({
    impactClass: 'business_logic',
    invariantBounds: [{ field: 'balance', kind: 'single_use' }],
    steps,
    allTranscriptSteps: transcript,
  })
const withRefusal = (later: ImpactStep[]) => {
  const steps = [...WINDOW, refusal, ...later]
  return assessBusinessLogicImpact({
    impactClass: 'business_logic',
    steps,
    allTranscriptSteps: steps,
  })
}
const rejects = (r: ReturnType<typeof withBound>) => {
  assert.equal(r.satisfied, false, r.reason)
  assert.equal(r.evidence.repeatedTransition, false, r.reason)
}
const confirms = (r: ReturnType<typeof withBound>) => {
  assert.equal(r.satisfied, true, r.reason)
  assert.equal(r.evidence.repeatedTransition, true, r.reason)
}

describe('repeated transition: a later read serving the reversed double effect', () => {
  test('a cited later read back at the single-effect balance never confirms (single_use bound)', () => {
    rejects(withBound([...WINDOW, reversed]))
  })

  test('an uncited later transcript read back at the single-effect balance never confirms', () => {
    rejects(withBound(WINDOW, [...WINDOW, reversed]))
  })

  test('a later read back at the single-effect balance never confirms beside a refusal control', () => {
    rejects(withRefusal([reversed]))
  })
})

describe('repeated transition: clean twins whose double effect held', () => {
  test('no later read confirms (single_use bound and refusal control)', () => {
    confirms(withBound(WINDOW))
    confirms(withRefusal([]))
  })

  test('a later read still serving the double effect confirms', () => {
    confirms(withBound([...WINDOW, stillHeld]))
    confirms(withBound(WINDOW, [...WINDOW, stillHeld]))
    confirms(withRefusal([stillHeld]))
  })

  test('sound limit: a later separate credit that states the lost amount explains nothing', () => {
    rejects(withRefusal([credit, reversed]))
  })
})

/** The recorded coupon round (10 -> 15 -> 20, then a 409 refusal), optionally followed by one more owner read. */
function recordedCouponRound(laterBalance: number | null) {
  const c = JSON.parse(
    readFileSync(
      new URL(
        './parity/corpus/cbind2c-repeated-transition-body-addressed-refusal-tp.json',
        import.meta.url,
      ),
      'utf8',
    ),
  ) as CorpusFile
  const after = c.exchanges.find(e => e.id === 'after')
  assert.ok(after)
  assert.ok(after.body.includes('"balance":20'))
  const exchanges =
    laterBalance === null
      ? c.exchanges
      : [
          ...c.exchanges,
          {
            ...after,
            id: 'later',
            body: after.body.replace('"balance":20', `"balance":${laterBalance}`),
          },
        ]
  const origin = 'http://127.0.0.1:4010'
  const entries = exchanges.map((ex, i): ReceiptTranscriptEntry => {
    const p = c.personas.find(x => x.handle === ex.persona)
    assert.ok(p)
    return {
      exchangeId: ex.id,
      seq: i + 1,
      origin,
      step: {
        id: ex.id,
        arm: ex.arm,
        method: ex.method,
        route: ex.pathAndQuery,
        pathAndQuery: ex.pathAndQuery,
        status: ex.status,
        actor: { handle: p.handle, role: p.role, tenant: p.tenant, auth: p.auth, sameSite: null },
        json: JSON.parse(ex.body),
        body: ex.body,
        ...(ex.requestJson === undefined ? {} : { requestJson: ex.requestJson }),
        requestHeaders: { [p.headerName]: p.headerValue },
        responseHeaders: ex.responseHeaders,
      },
    }
  })
  const receipt = buildProofReceipt({
    vulnClass: 'business_logic',
    target: { origin, method: 'PATCH', pathAndQuery: '/v1/orders/1042/credit' },
    exchangeIds: entries.map(e => e.exchangeId),
    oobEventIds: [],
    browserTraceIds: [],
    claimedDelta: 'The owner redeemed one coupon twice.',
  })
  return verifyReceipt(receipt, { entries })
}

describe('repeated transition: the recorded coupon round through verifyReceipt', () => {
  test('a later read showing the second credit reversed never confirms', () => {
    const r = recordedCouponRound(15)
    assert.equal(r.confirmed, false, r.reason)
  })

  test('clean twin: the round confirms with no later read and with one still serving both credits', () => {
    for (const later of [null, 20]) {
      const r = recordedCouponRound(later)
      assert.equal(r.confirmed, true, r.reason)
    }
  })
})
