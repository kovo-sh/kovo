/**
 * Canonical-route auto-armer: every canonical route's settlement-kind arm, the contract-gated anonymous control (parity
 * with the registry `+anon` mode contracts and the host anon-replay arms, 1-to-1 with the planner's `anon_replay`
 * sends), the exhaustive settlement dispatch, the registered origin-down resend budget and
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
import {
  hostAnonControlGateOf,
  resolveAutoArmerPlan,
} from '../src/server/verify/coding-prove/auto-armer/plan.ts'
import { autoArmerPreflightLines } from '../src/server/verify/coding-prove/auto-armer/preflight.ts'
import {
  HOST_ANON_REPLAY_ARMS,
  type SettlementArm,
} from '../src/server/verify/coding-prove/auto-armer/types.ts'
import { ANY_ANON_CONTROL } from '../src/server/verify/coding-prove/prove-arm-plan.ts'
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
import { planNegControls } from '../src/server/verify/coding-prove/prove-neg-control-planner.ts'
import { rbacTwinProbeArms } from '../src/server/verify/coding-prove/prove-rbac-twin-arms.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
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

test('anon gate parity: armed iff a same-kernel +anon contract settles on a host anon-replay arm', () => {
  const hostReplays: readonly string[] = HOST_ANON_REPLAY_ARMS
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
      else if (!hostReplays.includes(r.settlement))
        assert.deepEqual(plan.anonControl, {
          kind: 'declined',
          reason: 'script_binds_anon_control',
        })
      else assert.deepEqual(plan.anonControl, { kind: 'armed', modes: anon.map(m => m.mode) })
    }
  }
})

test('anon gate 1-to-1: the plan advertises armed iff the planner sends the anonymous replay', () => {
  const probe = { exchangeId: 'p', seq: 1 } as RecordedProveExchange
  const calls = [
    ...describeOracles().flatMap(r =>
      [undefined, ...explicitModesOf(r.canonical)].map(mode => ({ oracle: r.canonical, mode })),
    ),
    { oracle: 'temporal_revocation', mode: 'same_surface_reuse' },
    { oracle: 'no_such_oracle_route', mode: undefined },
  ]
  for (const call of calls) {
    const plan = resolveAutoArmerPlan(call, () => {})
    assert.deepEqual(hostAnonControlGateOf(call), plan.anonControl, call.oracle)
    const arms = planNegControls({ family: 'anon_replay', call, probe, plan: ANY_ANON_CONTROL })
    assert.equal(arms.length, plan.anonControl.kind === 'armed' ? 1 : 0, JSON.stringify(call))
  }
})

test('anon gate: script-bound and unrouted controls are never advertised as host-armed', () => {
  for (const [oracle, mode] of [['auth_state_machine', undefined]] as const) {
    const gate = resolveAutoArmerPlan({ oracle, mode }, () => {}).anonControl
    assert.deepEqual(gate, { kind: 'declined', reason: 'script_binds_anon_control' }, oracle)
  }
  // ASJ R4: a protocol_state `+anon` mode's anonymous control is a registry host role its kovo.diff hooks send.
  for (const [oracle, mode] of [
    ['protocol_state', 'csrf_bypass'],
    ['protocol_state', 'step_up_bypass'],
    ['protocol_state', 'jwt_oauth_bypass'],
    ['credential_redemption', undefined],
  ] as const) {
    const gate = resolveAutoArmerPlan({ oracle, mode }, () => {}).anonControl
    assert.equal(gate.kind, 'armed', oracle)
    for (const m of oracleModeContractsOf(oracle, mode).filter(c => c.requiresAnonControl))
      assert.ok(
        m.hostRoles.length > 0,
        `${m.mode}: an armed +anon protocol_state mode declares its host roles`,
      )
  }
  const temporal = resolveAutoArmerPlan({ oracle: 'temporal_revocation' }, () => {})
  assert.equal(temporal.kind, 'unrouted')
  assert.deepEqual(temporal.anonControl, {
    kind: 'declined',
    reason: 'unrouted_script_bound_controls',
  })
  const [line] = autoArmerPreflightLines({ oracle: 'temporal_revocation' }, () => {})
  assert.match(line!, /settles on kernel v8 family temporal_revocation; script-bound control role /)
  assert.match(
    line!,
    /anonControl\); no host anonymous control \(unrouted_script_bound_controls\)$/,
  )
})

test('preflight: the delete anonymous-control premise names only live victim custody', () => {
  const lines = autoArmerPreflightLines({ oracle: 'cross_tenant_write', mode: 'delete' }, () => {})
  const del = lines.find(l => l.includes('delete_anon_control'))
  assert.ok(del?.includes('adoptRecordedValue-bound'), del ?? 'no delete_anon_control line')
  assert.ok(!lines.some(l => l.includes('firstSight')), lines.join('\n'))
})

test('preflight parity: RBAC lists the twin disposal read then the anon control, as the twin broker sends them', () => {
  const lines = autoArmerPreflightLines({ oracle: 'intra_tenant_rbac', mode: 'bfla' }, () => {})
  const dry = lines.flatMap(l => /^host auto-brokered arm (\w+) /.exec(l)?.[1] ?? [])
  assert.deepEqual(dry, ['twin_disposal_read', 'delete_anon_control'], lines.join('\n'))
  const anonLine = lines.find(l => l.includes('delete_anon_control'))!
  assert.ok(anonLine.includes('an HTTP DELETE probe'), anonLine)
  assert.ok(anonLine.includes('disposable-twin form POST probe'), anonLine)
  // The live broker on a disposable-twin form-POST round: control on twin 7, beforeRead on target 9, probe on 9.
  const origin = 'http://127.0.0.1:4000'
  const ex = (seq: number, roleTag: string, method: string, path: string, status: number) =>
    ({
      ...{ exchangeId: `e${seq}`, seq, roleTag, method, path, pathAndQuery: path, status, origin },
      ...{ query: {}, requestHeaders: {}, requestBody: undefined, actorPersona: 'admin' },
    }) as unknown as RecordedProveExchange
  const state = {
    exchanges: [
      ex(1, 'privilegedControl', 'POST', '/fixture-a/items/7/delete', 303),
      ex(2, 'beforeRead', 'GET', '/fixture-a/items/9', 200),
    ],
  } as unknown as RoundState
  const resolvedUrl = new URL(`${origin}/fixture-a/items/9/delete`)
  const decoded = decodeProtocolRequest({
    ...{ origin, method: 'POST', path: resolvedUrl.pathname, query: {}, headers: {} },
    body: undefined,
  })
  const anon = () =>
    ({ code: 'delete_anon_control', placement: 'pre_probe', persona: 'anonymous' }) as never
  const live = rbacTwinProbeArms(state, { method: 'POST', resolvedUrl }, decoded, anon)
  assert.deepEqual(
    live.map(a => a.code),
    dry,
  )
  assert.equal(live[0]?.request.url, `${origin}/fixture-a/items/7`)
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
