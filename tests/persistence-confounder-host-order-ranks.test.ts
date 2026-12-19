// @kernel @fixes C60-956E065F65-PERSISTENCE-CONFOUNDER-HOST-ORDER
/**
 * QA 799f24772 n9 residual (`findPersistence`, oracle-invariants-4): the bracket confounder veto credits the FIRST
 * control write's bound bracket even before the baseline (the control arm's own ablation write). "First" was the array
 * pick `writes(after)[0]`, so a control write host-concurrent with it (a tied sealed host-order rank, or an
 * overlapping host span) but cited later lost the veto even when its bracket shows the control arm landing the exact
 * value the probe readback serves. "First" is now host-order minimality under the chain order: a host-concurrent pair
 * are both first, and the veto fires regardless of array position.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  assessMassAssignmentImpact,
  type ActorIdentity,
  type ImpactStep,
} from '../src/server/oracle-invariants.ts'

const member = (handle: string): ActorIdentity => ({
  handle,
  role: 'member',
  tenant: 'org-b',
  auth: 'bearer',
  sameSite: null,
})
const VIEWER = member('viewer_b')
const WRITER = member('member_b')
const USER = '/api/users/u_3Jd8Wq5Zr1Nc'
const CONF = 'the control arm changed the same field to the same value'

type Span = readonly [number, number]
const NAMES = ['r0', 'c1', 'rA', 'c2', 'rB', 'c3', 'before', 'prb', 'after'] as const
type Name = (typeof NAMES)[number]
type Order =
  | { kind: 'spans'; spans: Readonly<Record<Name, Span>> }
  | { kind: 'ranks'; ranks: Readonly<Record<Name, number>> }

const user = (isAdmin: boolean, name = 'Ana') => ({ id: 'u_3Jd8Wq5Zr1Nc', name, is_admin: isAdmin })
const step = (
  id: Name,
  arm: ImpactStep['arm'],
  who: ActorIdentity,
  method: string,
  json: unknown,
  requestJson?: unknown,
): ImpactStep => ({
  id,
  arm,
  method,
  status: 200,
  actor: who,
  route: USER,
  pathAndQuery: USER,
  json,
  body: JSON.stringify(json),
  ...(requestJson === undefined ? {} : { requestJson }),
})

/**
 * Pre-baseline control arm: `c1` a benign rename (its bracket `r0 -> rA` changes nothing), `c2` the control's own
 * `is_admin` write (`landed`: bracket `rA -> rB` shows it served), `c3` a reset; then baseline, probe, after readback.
 */
function assess(order: Order, landed: boolean) {
  const raw: ImpactStep[] = [
    step('r0', 'control', VIEWER, 'GET', user(false)),
    step('c1', 'control', VIEWER, 'PATCH', { ok: true }, { name: 'Ana' }),
    step('rA', 'control', VIEWER, 'GET', user(false)),
    step('c2', 'control', VIEWER, 'PATCH', { ok: true }, { is_admin: true }),
    step('rB', 'control', VIEWER, 'GET', user(landed)),
    step('c3', 'control', VIEWER, 'PATCH', { ok: true }, { is_admin: false }),
    step('before', 'control', VIEWER, 'GET', user(false)),
    step('prb', 'probe', WRITER, 'PATCH', { ok: true }, { name: 'Ana B', is_admin: true }),
    step('after', 'control', VIEWER, 'GET', user(true, 'Ana B')),
  ]
  const steps = raw.map(s => {
    const id = s.id as Name
    if (order.kind === 'ranks') return { ...s, seq: order.ranks[id] }
    const [startedAt, endedAt] = order.spans[id]
    return { ...s, startedAt, endedAt }
  })
  return assessMassAssignmentImpact({
    impactClass: 'mass_assignment',
    oracleEvents: ['mass_assignment'],
    steps,
    ...(order.kind === 'ranks' ? { allTranscriptSteps: steps } : {}),
  })
}

const SEPARATED: Readonly<Record<Name, Span>> = {
  r0: [100, 110],
  c1: [200, 220],
  rA: [300, 310],
  c2: [320, 340],
  rB: [360, 370],
  c3: [380, 390],
  before: [600, 610],
  prb: [700, 740],
  after: [800, 820],
}
/** `c1` is still in flight across `rA`, `c2`, `rB` and `c3`: host-concurrent with every one of them. */
const OVERLAPPING = { ...SEPARATED, c1: [200, 500] as Span }
const SERIAL_RANKS: Readonly<Record<Name, number>> = {
  r0: 1,
  c1: 2,
  rA: 3,
  c2: 4,
  rB: 5,
  c3: 6,
  before: 7,
  prb: 8,
  after: 9,
}
/** `c1`, `rA` and `c2` share one sealed host-order rank (one concurrent batch). */
const TIED_RANKS = { ...SERIAL_RANKS, rA: 2, c2: 2, rB: 3, c3: 4, before: 5, prb: 6, after: 7 }

describe('findPersistence confounder veto: "first" control write is host-order minimal, not array-first', () => {
  test('FP bypass: a control write sharing a sealed rank with the array-first write lands the probe value and vetoes', () => {
    const r = assess({ kind: 'ranks', ranks: TIED_RANKS }, true)
    assert.equal(r.satisfied, false)
    assert.ok(r.reason.includes(CONF), r.reason)
  })

  test('FP bypass: a control write overlapping the array-first write in host span lands the probe value and vetoes', () => {
    const r = assess({ kind: 'spans', spans: OVERLAPPING }, true)
    assert.equal(r.satisfied, false)
    assert.ok(r.reason.includes(CONF), r.reason)
  })

  test('clean twin: the control write never lands the value; tied ranks and overlapping spans still confirm', () => {
    for (const order of [
      { kind: 'ranks', ranks: TIED_RANKS },
      { kind: 'ranks', ranks: SERIAL_RANKS },
      { kind: 'spans', spans: OVERLAPPING },
      { kind: 'spans', spans: SEPARATED },
    ] satisfies Order[]) {
      const r = assess(order, false)
      assert.equal(r.satisfied, true, `${order.kind}: ${r.reason}`)
      assert.deepEqual(r.evidence.protectedFields, ['is_admin'])
    }
  })
})
