/**
 * Canonical-route auto-armer: every canonical route's settlement-kind arm, the contract-gated anonymous control (parity
 * with the registry `+anon` mode contracts and the host anon-replay arms, 1-to-1 with the planner's `anon_replay`
 * sends), the settlement dispatch of a real `settleRound`, the registered origin-down resend budget and
 * the post-verdict sub-round's shared causal axis.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { HOST_CONTROL_ORIGIN_DOWN_RESENDS } from '../src/server/core/budgets/run-safety-budgets-workload.ts'
import {
  hostAnonControlGateOf,
  resolveAutoArmerPlan,
  type SettlementArm,
} from '../src/server/verify/coding-prove/choreography/arm-plan.ts'
import {
  postVerdictSubRound,
  sendWithOriginDownResend,
} from '../src/server/verify/coding-prove/choreography/spine.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { settleRound } from '../src/server/verify/coding-prove/prove-host-settlement.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { planNegControls } from '../src/server/verify/coding-prove/choreography/neg-controls.ts'
import { ANY_ANON_CONTROL } from '../src/server/verify/coding-prove/choreography/control-arm-builders.ts'
import {
  newRoundOrderClock,
  nextHostTick,
  recordHostOrder,
  roundHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import {
  describeOracles,
  explicitModesOf,
  oracleModeContractsOf,
} from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { rbacTwinProbeArms } from '../src/server/verify/coding-prove/prove-rbac-twin-arms.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { SENSITIVE_DISCLOSURE_ORACLE } from '../src/server/verify/coding-prove/projector/disclosure-settlement.ts'
import { newRoundChoreographyState } from '../src/server/verify/coding-prove/choreography/round-choreography-state.ts'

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
  const hostReplays: readonly string[] = [
    'tenancy',
    'intra_tenant_rbac',
    'field_scope_rls',
    'header_contract',
  ]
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
      else if (!hostReplays.includes(r.settlement)) {
        const legs = anon.filter(m => m.hostRoles.length > 0)
        assert.deepEqual(
          plan.anonControl,
          legs.length === 0
            ? { kind: 'declined', reason: 'script_binds_anon_control' }
            : {
                kind: 'host_role_legs',
                modes: legs.map(m => m.mode),
                roles: [...new Set(legs.flatMap(m => m.hostRoles))],
              },
        )
      } else assert.deepEqual(plan.anonControl, { kind: 'armed', modes: anon.map(m => m.mode) })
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
  const gate = resolveAutoArmerPlan({ oracle: 'auth_bypass' }, () => {}).anonControl
  assert.deepEqual(gate, { kind: 'declined', reason: 'script_binds_anon_control' })
  const temporal = resolveAutoArmerPlan({ oracle: 'temporal_revocation' }, () => {})
  assert.equal(temporal.kind, 'unrouted')
  assert.deepEqual(temporal.anonControl, {
    kind: 'declined',
    reason: 'unrouted_script_bound_controls',
  })
})

test('RBAC twin broker sends the twin disposal read, then the anon control', () => {
  // The live broker on a disposable-twin form-POST round: control on twin 7, beforeRead on target 9, probe on 9.
  const origin = 'http://127.0.0.1:4000'
  const ex = (seq: number, roleTag: string, method: string, path: string, status: number) =>
    ({
      ...{ exchangeId: `e${seq}`, seq, roleTag, method, path, pathAndQuery: path, status, origin },
      ...{ query: {}, requestHeaders: {}, requestBody: undefined, actorPersona: 'admin' },
    }) as unknown as RecordedProveExchange
  const state = {
    hostClock: newRoundOrderClock(),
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
  const anon = () => [
    { code: 'delete_anon_control', placement: 'pre_probe', persona: 'anonymous' } as never,
  ]
  const live = rbacTwinProbeArms(state, { method: 'POST', resolvedUrl }, decoded, anon)
  assert.deepEqual(
    live.map(a => a.code),
    ['twin_disposal_read', 'delete_anon_control'],
  )
  assert.equal(live[0]?.request.url, `${origin}/fixture-a/items/7`)
})

test('anon gate: kernels consuming no anonymous control never receive one', () => {
  const nonAnon = [
    'auth_state_machine',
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

test('plan + dispatch: resolved routes reach their arm, unknown oracles the unrouted settlement', async () => {
  const PREFIX = 'coding_prove.auto_armer.'
  const ROUTED = 'coding_prove.route_settlement.dispatched.'
  const settle = async (oracle: string): Promise<readonly string[]> => {
    const c = counters()
    const core = buildProveHostCore({
      ...proveHostTestPorts(bindRecordedEvidence(new HostFactLog(), assert.fail).evidence),
      ...{ runId: 'plan-dispatch', targetOrigin: 'http://127.0.0.1:4000', personas: [] },
      send: assert.fail,
      onCounter: c.sink,
    })
    const input = { oracle, args: {}, script: '' }
    const used = new Set<string>()
    const none = new Map()
    const { state } = openRoundSandbox(core, 1, 1, input, used, none, [], PROOF_ROUND_IO, null)
    const out = await settleRound(core, state, input, used)
    assert.equal(out.confirmed, false, oracle)
    // The anonymous-control gate's own counter is the gate tests' subject.
    return c.seen.filter(
      n => !n.startsWith(`${PREFIX}anon_control.`) && /auto_armer|route_settlement/.test(n),
    )
  }
  const dispatched = (arm: string) => [
    `${PREFIX}plan_resolved`,
    `${PREFIX}settlement_dispatched`,
    `${PREFIX}settlement_dispatched.${arm}`,
  ]
  const routed = (arm: string) => [...dispatched(arm), `${ROUTED}${arm}`]
  assert.deepEqual(await settle('tenancy_handle_squat'), routed('tenancy'))
  assert.deepEqual(await settle(SENSITIVE_DISCLOSURE_ORACLE), routed('field_scope_rls'))
  assert.equal(resolveAutoArmerPlan({ oracle: 'no_such_oracle_route' }, () => {}).kind, 'unrouted')
  assert.deepEqual(await settle('no_such_oracle_route'), dispatched('unrouted'))
  const arms: readonly SettlementArm[] = describeOracles().map(r => r.settlement)
  assert.ok(arms.includes('tenancy'))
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
  const parent = {
    hostClock: newRoundOrderClock(),
    exchanges: [{ exchangeId: 'a' }],
    canaries: [],
    choreography: newRoundChoreographyState(),
    seq: 1,
  } as unknown as RoundState
  recordHostOrder(parent, 'a', nextHostTick(parent), nextHostTick(parent))
  const sub = postVerdictSubRound(parent, () => {})
  sub.exchanges.push({ exchangeId: 'b' } as RoundState['exchanges'][number])
  sub.seq += 1
  assert.equal(parent.exchanges.length, 1)
  assert.equal(sub.exchanges.length, 2)
  assert.equal(parent.seq, 2)
  assert.deepEqual(roundHostOrder(sub, 'a'), { sentOrder: 1, doneOrder: 2 })
  recordHostOrder(sub, 'b', nextHostTick(sub), nextHostTick(sub))
  assert.deepEqual(roundHostOrder(parent, 'b'), { sentOrder: 3, doneOrder: 4 })
})
