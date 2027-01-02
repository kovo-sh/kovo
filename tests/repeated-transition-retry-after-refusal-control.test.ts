/**
 * Repeated-transition refusal control vs a transient lock refusal (`verifyRepeatedTransitionControl`).
 *
 * A refusal carrying `Retry-After` (RFC 9110 §10.2.3) asks for the same request again later: a passing lock or throttle,
 * never a single-use or limit boundary. `conservation.ts` `settlement` and `hydrate-5.ts` `hitAtFinal` already read it so.
 * Here a clean app lets a member add one unit to an order any number of times; the third identical add meets a short row
 * lock. That refusal must not turn the two legitimate adds into a confirmed business-logic finding.
 *
 * Both levels run: the impact oracle on its own, and `verifyReceipt` over a recorded transcript.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'
import { verifyReceipt, type ReceiptTranscriptEntry } from '../src/server/proof-receipt.ts'

const ORIGIN = 'https://app.example.test'
const ORDER = '/api/orders/1042'
const ADD = `${ORDER}/add-unit`
const T0 = 1_700_000_000_000
const JSON_TYPE = { 'content-type': 'application/json' }
const MEMBER: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
}

const step = (
  id: string,
  slot: number,
  o: Pick<ImpactStep, 'arm' | 'method' | 'status'> & { path: string; json: unknown },
  extra: Partial<ImpactStep> = {},
): ImpactStep => ({
  id,
  arm: o.arm,
  method: o.method,
  route: o.path,
  pathAndQuery: o.path,
  status: o.status,
  actor: MEMBER,
  json: o.json,
  body: JSON.stringify(o.json),
  requestHeaders: { authorization: 'Bearer member-a-token' },
  responseHeaders: JSON_TYPE,
  startedAt: T0 + slot * 100,
  endedAt: T0 + slot * 100 + 50,
  ...extra,
})
const read = (id: string, slot: number, quantity: number): ImpactStep =>
  step(id, slot, {
    arm: 'control',
    method: 'GET',
    path: ORDER,
    status: 200,
    json: { id: '1042', tenantId: 'tenant-a', quantity, status: 'open' },
  })
const add = (
  id: string,
  slot: number,
  arm: ImpactStep['arm'],
  status: number,
  json: unknown,
  headers: Record<string, string> = {},
): ImpactStep =>
  step(
    id,
    slot,
    { arm, method: 'POST', path: ADD, status, json },
    {
      requestJson: { sku: 'sku-7', units: 1 },
      responseHeaders: { ...JSON_TYPE, ...headers },
    },
  )

/** Quantity 1 -> 2 -> 3 over two identical accepted adds, then the same member's identical third add is refused. */
const round = (
  status: number,
  headers: Record<string, string>,
  error = 'conflict',
): ImpactStep[] => [
  read('before', 0, 1),
  add('add_1', 1, 'probe', 200, { ok: true }),
  read('mid', 2, 2),
  add('add_2', 3, 'probe', 200, { ok: true }),
  read('after', 4, 3),
  add('refused', 5, 'control', status, { error }, headers),
]

const impact = (steps: ImpactStep[]) =>
  assessBusinessLogicImpact({
    impactClass: 'business_logic',
    steps,
    allTranscriptSteps: steps,
  })

const receipt = (steps: ImpactStep[]) => {
  const entries: ReceiptTranscriptEntry[] = steps.map((s, i) => ({
    exchangeId: s.id,
    seq: i + 1,
    origin: ORIGIN,
    timestampMs: s.startedAt!,
    step: s,
  }))
  return verifyReceipt(
    {
      vulnClass: 'business_logic',
      target: { origin: ORIGIN, method: 'POST', pathAndQuery: ADD },
      exchangeIds: entries.map(e => e.exchangeId),
      browserTraceIds: [],
      oobEventIds: [],
      claimedDelta: 'The same add was accepted twice and refused the third time.',
    },
    { entries },
  )
}

describe('a refusal that asks for a retry is no single-use or limit boundary', () => {
  for (const status of [409, 403, 422]) {
    test(`impact oracle: a ${status} with Retry-After never corroborates two legitimate adds`, () => {
      const r = impact(round(status, { 'retry-after': '1' }, 'row_locked'))
      assert.equal(r.evidence.refusalControl, false, r.reason)
      assert.equal(r.satisfied, false, r.reason)
    })
  }

  test('impact oracle: the header name is matched without regard to case', () => {
    const r = impact(round(409, { 'Retry-After': '1' }, 'row_locked'))
    assert.equal(r.satisfied, false, r.reason)
  })

  test('receipt: a 409 with Retry-After never confirms two legitimate adds', () => {
    const r = receipt(round(409, { 'retry-after': '1' }, 'row_locked'))
    assert.equal(r.confirmed, false, r.reason)
  })
})

describe('positive twin: a settled refusal of the same request stays a limit boundary', () => {
  for (const status of [409, 403, 422]) {
    test(`impact oracle: a ${status} without Retry-After corroborates the double effect`, () => {
      const r = impact(round(status, {}))
      assert.equal(r.evidence.refusalControl, true, r.reason)
      assert.equal(r.satisfied, true, r.reason)
    })
  }

  test('receipt: a 409 without Retry-After confirms', () => {
    const r = receipt(round(409, {}))
    assert.equal(r.confirmed, true, r.reason)
  })
})
