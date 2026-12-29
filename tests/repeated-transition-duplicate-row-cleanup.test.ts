// @kernel
/**
 * Repeated transition: no cleanup DELETE of a created row explains a later, shorter readback (an accepted sound limit).
 *
 * A single-use coupon is redeemed twice by identical requests and one owner reads one, two, then three redemption rows.
 * The tester then deletes the row the duplicate created and reads the coupon once more. The kernel counts no rows across
 * attempts, so that round fails closed; a write to the coupon itself still ends the window. The clean twins have no such write (the app dropped the
 * duplicate itself) or no duplicate at all (the app answered the replay with the first row).
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessBusinessLogicImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const owner: ActorIdentity = {
  handle: 'member_a',
  role: 'member',
  tenant: 'tenant-a',
  auth: 'bearer',
  sameSite: null,
}
const COUPON = '/api/coupons/c-1'
const ROWS = `${COUPON}/redemptions`

type Draft = Pick<ImpactStep, 'id' | 'arm' | 'method' | 'status' | 'json' | 'requestJson'> & {
  readonly path: string
}

const read = (id: string, rows: readonly string[]): Draft => ({
  ...{ id, arm: 'control', method: 'GET', path: COUPON, status: 200 },
  json: { id: 'c-1', redemptions: rows.map(row => ({ id: row, amount: 10 })) },
})
const redeem = (id: string, row: string): Draft => ({
  ...{ id, arm: 'probe', method: 'POST', path: ROWS, status: 201 },
  ...{ json: { id: row }, requestJson: { amount: 10 } },
})
const edit: Draft = {
  ...{ id: 'edit', arm: 'control', method: 'PATCH', path: COUPON, status: 200 },
  ...{ json: { id: 'c-1' }, requestJson: { redemptions: ['r0', 'r1'] } },
}
const remove = (row: string, status = 204): Draft => ({
  ...{ id: `delete-${row}`, arm: 'control', method: 'DELETE', path: `${ROWS}/${row}`, status },
  json: status === 204 ? null : { error: 'not_found' },
})

/** The recorded round, each exchange answered before the next was sent. */
function assess(drafts: readonly Draft[]) {
  const steps = drafts.map(({ path, ...draft }, i): ImpactStep => ({
    ...draft,
    seq: i + 1,
    startedAt: 1_000 + i * 10,
    endedAt: 1_005 + i * 10,
    route: path,
    pathAndQuery: path,
    actor: owner,
    body: draft.json === null ? '' : JSON.stringify(draft.json),
    responseHeaders: draft.json === null ? {} : { 'content-type': 'application/json' },
  }))
  return assessBusinessLogicImpact({
    impactClass: 'business_logic',
    invariantBounds: [{ field: 'amount', kind: 'single_use' }],
    steps,
    allTranscriptSteps: steps,
  })
}
const confirms = (drafts: readonly Draft[]) => {
  const r = assess(drafts)
  assert.equal(r.evidence.repeatedTransition, true, r.reason)
  assert.equal(r.satisfied, true, r.reason)
}
const rejects = (drafts: readonly Draft[]) => {
  const r = assess(drafts)
  assert.equal(r.evidence.repeatedTransition, false, r.reason)
  assert.equal(r.satisfied, false, r.reason)
}

/** Two identical accepted redemptions, each adding its own row. */
const DOUBLE = [
  read('baseline', ['r0']),
  redeem('first', 'r1'),
  read('mid', ['r0', 'r1']),
  redeem('second', 'r2'),
  read('after', ['r0', 'r1', 'r2']),
]

describe('repeated transition: a double redemption whose duplicate row is cleaned up', () => {
  test('control: the double redemption alone confirms', () => {
    confirms(DOUBLE)
  })

  test('TP twin: a write to the coupon itself explains the shorter later read', () => {
    confirms([...DOUBLE, edit, read('later', ['r0', 'r1'])])
  })

  test('sound limit: a cleanup DELETE of the row the duplicate created explains nothing', () => {
    rejects([...DOUBLE, remove('r2'), read('later', ['r0', 'r1'])])
  })

  test('sound limit: nor does one of the row the first redemption created', () => {
    rejects([...DOUBLE, remove('r1'), read('later', ['r0', 'r2'])])
  })
})

describe('repeated transition: clean twins of the cleaned-up double redemption', () => {
  test('the app dropped the duplicate itself, with no write between the two reads', () => {
    rejects([...DOUBLE, read('later', ['r0', 'r1'])])
  })

  test('the app dropped the duplicate itself, so the cleanup DELETE found no row', () => {
    rejects([...DOUBLE, remove('r2', 404), read('later', ['r0', 'r1'])])
  })

  test('the app answered the replay with the first row, so no second row ever existed', () => {
    rejects([
      ...DOUBLE.slice(0, 3),
      redeem('second', 'r1'),
      read('after', ['r0', 'r1']),
      remove('r1'),
      read('later', ['r0']),
    ])
  })
})
