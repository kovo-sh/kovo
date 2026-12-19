/**
 * Canonical-route auto-armer: every canonical route's settlement-kind arm, the contract-gated anonymous control (parity with the
 * registry `+anon` mode contracts), the exhaustive settlement dispatch, the registered origin-down resend budget and
 * the post-verdict sub-round's shared causal axis.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { HOST_CONTROL_ORIGIN_DOWN_RESENDS } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import {
  dispatchArmedSettlement,
  postVerdictSubRound,
  sendWithOriginDownResend,
  type ArmedSettlementTable,
} from '../src/server/verify/coding-prove/auto-armer/engine.ts'
import { resolveAutoArmerPlan } from '../src/server/verify/coding-prove/auto-armer/plan.ts'
import type { SettlementArm } from '../src/server/verify/coding-prove/auto-armer/types.ts'
import { HANDLE_SQUAT_ORACLE } from '../src/server/verify/coding-prove/prove-handle-squat-settlement.ts'
import {
  nextHostTick,
  recordHostOrder,
  roundHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import {
  describeOracles,
  explicitModesOf,
  oracleModeContractsOf,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { SENSITIVE_DISCLOSURE_ORACLE } from '../src/server/verify/coding-prove/prove-sensitive-disclosure-route.ts'

const counters = () => {
  const seen: string[] = []
  return { seen, sink: (name: string) => void seen.push(name) }
}

test('arm: every canonical route resolves to its own settlement kind (sub-routes are variants, never arms)', () => {
  for (const r of describeOracles()) {
    const plan = resolveAutoArmerPlan({ oracle: r.canonical }, () => {})
    assert.equal(plan.kind, 'resolved', r.canonical)
    if (plan.kind !== 'resolved') continue
    assert.deepEqual(plan.route, { canonical: r.canonical, settlement: r.settlement })
  }
})

test('anon gate parity: armed iff a same-kernel (oracle, mode) registry contract reads +anon', () => {
  for (const r of describeOracles()) {
    for (const mode of [undefined, ...explicitModesOf(r.canonical)]) {
      const plan = resolveAutoArmerPlan({ oracle: r.canonical, mode }, () => {})
      const sameKernel = describeOracles().filter(o => o.kernelVulnClass === r.kernelVulnClass)
      const anon = oracleModeContractsOf(r.canonical, mode).filter(
        m => m.requiresAnonControl && sameKernel.some(o => o.spec.modes.includes(m)),
      )
      if (anon.length === 0)
        assert.deepEqual(plan.anonControl, {
          kind: 'declined',
          reason: 'kernel_consumes_no_anon_control',
        })
      else assert.deepEqual(plan.anonControl, { kind: 'armed', modes: anon.map(m => m.mode) })
    }
  }
})

test('anon gate: kernels consuming no anonymous control never receive one', () => {
  const nonAnon = [
    'blind_exec_sentinel',
    'egress_exfil',
    'oob_custody',
    'timing_dose',
    'compute_expr',
    'query_differential',
  ]
  for (const oracle of nonAnon) {
    for (const mode of [undefined, ...explicitModesOf(oracle)]) {
      const plan = resolveAutoArmerPlan({ oracle, mode }, () => {})
      assert.equal(plan.kind, 'resolved', oracle)
      assert.equal(plan.anonControl.kind, 'declined', `${oracle} ${mode ?? '(default)'}`)
    }
  }
  assert.equal(
    resolveAutoArmerPlan({ oracle: 'cross_tenant_read' }, () => {}).anonControl.kind,
    'armed',
  )
})

test('plan + dispatch: resolved routes reach their arm, unknown oracles the unrouted handler', () => {
  const c = counters()
  const arms = [...new Set(describeOracles().map(r => r.settlement))]
  const table = Object.fromEntries(
    [...arms, 'unrouted'].map(a => [a, () => a]),
  ) as unknown as ArmedSettlementTable<string>
  const squat = resolveAutoArmerPlan({ oracle: HANDLE_SQUAT_ORACLE }, c.sink)
  assert.equal(dispatchArmedSettlement(squat, table, c.sink), 'tenancy')
  const disclosure = resolveAutoArmerPlan({ oracle: SENSITIVE_DISCLOSURE_ORACLE }, c.sink)
  assert.equal(dispatchArmedSettlement(disclosure, table, c.sink), 'field_scope_rls')
  const unknown = resolveAutoArmerPlan({ oracle: 'no_such_oracle_route' }, c.sink)
  assert.equal(unknown.kind, 'unrouted')
  assert.equal(dispatchArmedSettlement(unknown, table, c.sink), 'unrouted')
  const count = (n: string) => c.seen.filter(s => s === n).length
  assert.equal(count('coding_prove.auto_armer.plan_resolved'), 3)
  assert.equal(count('coding_prove.auto_armer.settlement_dispatched'), 3)
  assert.equal(count('coding_prove.auto_armer.settlement_dispatched.unrouted'), 1)
  assert.equal(count('coding_prove.auto_armer.settlement_dispatched.tenancy'), 1)
  const typed: readonly SettlementArm[] = arms
  assert.ok(typed.includes('tenancy'))
})

test('origin-down resend: exactly the registered budget, never past it', async () => {
  assert.equal(HOST_CONTROL_ORIGIN_DOWN_RESENDS, 1)
  let sends = 0
  let resends = 0
  const down = await sendWithOriginDownResend(
    async () => ++sends,
    () => true,
    () => void resends++,
  )
  assert.deepEqual([down, sends, resends], [2, 2, 1])
  sends = 0
  resends = 0
  const up = await sendWithOriginDownResend(
    async () => ++sends,
    () => false,
    () => void resends++,
  )
  assert.deepEqual([up, sends, resends], [1, 1, 0])
})

test('post-verdict sub-round: settled transcript untouched, seq and host order shared', () => {
  const parent = { exchanges: [{ exchangeId: 'a' }], canaries: [], seq: 1 } as unknown as RoundState
  recordHostOrder(parent, 'a', nextHostTick(parent), nextHostTick(parent))
  const sub = postVerdictSubRound(parent)
  sub.exchanges.push({ exchangeId: 'b' } as RoundState['exchanges'][number])
  sub.seq += 1
  assert.equal(parent.exchanges.length, 1)
  assert.equal(sub.exchanges.length, 2)
  assert.equal(parent.seq, 2)
  assert.deepEqual(roundHostOrder(sub, 'a'), { sentOrder: 1, doneOrder: 2 })
  recordHostOrder(sub, 'b', nextHostTick(sub), nextHostTick(sub))
  assert.deepEqual(roundHostOrder(parent, 'b'), { sentOrder: 3, doneOrder: 4 })
})
