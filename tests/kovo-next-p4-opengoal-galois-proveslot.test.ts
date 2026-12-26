/**
 * KOVO-NEXT-P4 Rung-1 (<5s, $0, no network) pins:
 *   - the `OpenGoal` tactic loop discharges `NeedAnonControl` / `NeedRoleDominanceWitness` to `qed` through the
 *     caller's re-judge only, halts at once on `refuted` (a control that bound on the claimed dimension), and never
 *     re-dispatches a tactic it already discharged; the production table binds a live broker wherever the route's gate
 *     and persona pairing name one; goals read the relayed `primitiveMiss` and the `(family, cause, rewitness)` triple;
 *   - Active Galois RBAC calibration (Object-ACL Separation): object-scoped `403`s calibrate role dominance only when
 *     uniform across >= 2 distinct attested owners; object-unscoped ones always calibrate.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AutoArmerPlan } from '../src/server/verify/coding-prove/choreography/arm-plan.ts'
import {
  goalStateOf,
  settlementTacticTableOf,
  type DischargerTactic,
  type DischargerTable,
} from '../src/server/verify/coding-prove/choreography/spine.ts'
import {
  calibrateRoleDominance,
  type CalibrationRead,
} from '../src/server/verify/coding-prove/galois-rbac-calibration.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { runDeclaredLoop } from './helpers/opengoal-loop.ts'

const HOST_TACTICS = [
  'NeedAnonControl',
  'NeedThirdTenantControl',
  'NeedRoleDominanceWitness',
  'NeedFreshRebracket',
  'NeedSecondMetamorphicPair',
  'NeedFreshPersistenceRead',
  'NeedUnauthPrivateWitness',
  'NeedSiblingGuardWitness',
] as const satisfies readonly DischargerTactic[]

type Unsat = NonNullable<RoundExecutionResult['obligationUnsat']>

const plan = (canonical: string, anon: AutoArmerPlan['anonControl']): AutoArmerPlan =>
  ({
    kind: 'resolved',
    route: { canonical, settlement: canonical },
    mode: undefined,
    anonControl: anon,
  }) as AutoArmerPlan

const unsatOf = (cause: Unsat['cause'], nextMove: string): Unsat =>
  ({
    ok: false,
    code: 'leaf_control',
    cause,
    citations: { exchangeIds: [], role: 'obligation_arm' },
    nextMove,
    edit: { path: [0], rewitness: ['control'] },
    core: ['leaf_control'],
  }) as unknown as Unsat

const missingControl = (dimension: 'principal' | 'operation'): Unsat =>
  unsatOf(
    {
      kind: 'control_not_contrasted',
      dimension,
      reading: { kind: 'missing' },
    } as unknown as Unsat['cause'],
    'contrast_control',
  )
const boundControl = unsatOf(
  {
    kind: 'control_not_contrasted',
    dimension: 'principal',
    reading: { kind: 'bound' },
  } as Unsat['cause'],
  'contrast_control',
)

const rejected = (obligationUnsat?: Unsat): RoundExecutionResult => ({
  confirmed: false,
  reasonCode: 'kernel_reject',
  ...(obligationUnsat ? { obligationUnsat } : {}),
})
const confirmed: RoundExecutionResult = { confirmed: true, reasonCode: 'confirmed' }

function brokerTable(sends: DischargerTactic[], only: DischargerTactic): DischargerTable {
  const entries = HOST_TACTICS.map(t => [
    t,
    t === only
      ? {
          kind: 'broker' as const,
          discharge: async () => {
            sends.push(t)
            return { kind: 'sent' as const }
          },
        }
      : { kind: 'declined' as const, reason: 'no_host_broker' as const },
  ])
  return Object.fromEntries(entries) as DischargerTable
}

const counterSink = () => {
  const seen: string[] = []
  return { seen, onCounter: (n: string) => void seen.push(n) }
}

test('goal states: confirmed is qed, a stage reject is refuted, a missing control is an open goal', () => {
  const p = plan('header_contract', { kind: 'armed', modes: ['x'] })
  assert.deepEqual(goalStateOf(confirmed, p), { kind: 'qed' })
  assert.equal(goalStateOf(rejected(), p).kind, 'refuted')
  const open = goalStateOf(rejected(missingControl('principal')), p)
  assert.equal(open.kind, 'open_goals')
  if (open.kind === 'open_goals') assert.equal(open.goals[0].tactic, 'NeedAnonControl')
  const rbac = goalStateOf(
    rejected(missingControl('principal')),
    plan('intra_tenant_rbac', p.anonControl),
  )
  if (rbac.kind !== 'open_goals') assert.fail(rbac.kind)
  assert.equal(rbac.goals[0].tactic, 'NeedRoleDominanceWitness')
  const tenancy = goalStateOf(
    rejected(missingControl('principal')),
    plan('cross_tenant_read', p.anonControl),
  )
  if (tenancy.kind !== 'open_goals') assert.fail(tenancy.kind)
  assert.equal(tenancy.goals[0].tactic, 'NeedThirdTenantControl')
})

for (const [canonical, tactic] of [
  ['header_contract', 'NeedAnonControl'],
  ['intra_tenant_rbac', 'NeedRoleDominanceWitness'],
] as const) {
  test(`${tactic}: the host tactic is discharged once and the re-judged round is qed`, async () => {
    const sends: DischargerTactic[] = []
    let rejudged = 0
    const { seen, onCounter } = counterSink()
    const out = await runDeclaredLoop({
      initial: rejected(missingControl('principal')),
      plan: plan(canonical, { kind: 'armed', modes: ['m'] }),
      tactics: brokerTable(sends, tactic),
      rejudge: async () => {
        rejudged += 1
        return confirmed
      },
      onCounter,
    })
    assert.deepEqual(out.end, { kind: 'qed' })
    assert.deepEqual(out.discharged, [tactic])
    assert.deepEqual(sends, [tactic])
    assert.equal(rejudged, 1)
    assert.ok(seen.includes('coding_prove.opengoal.end.qed'))
  })
}

test('refuted: a control that bound on the claimed dimension halts at once (no tactic, no re-judge)', async () => {
  const sends: DischargerTactic[] = []
  let rejudged = 0
  const out = await runDeclaredLoop({
    initial: rejected(boundControl),
    plan: plan('header_contract', { kind: 'armed', modes: ['m'] }),
    tactics: brokerTable(sends, 'NeedAnonControl'),
    rejudge: async () => {
      rejudged += 1
      return confirmed
    },
    onCounter: () => {},
  })
  assert.equal(out.end.kind, 'refuted')
  if (out.end.kind === 'refuted') assert.equal(out.end.refutation.kind, 'control_contradicts_claim')
  assert.deepEqual(sends, [])
  assert.equal(rejudged, 0)
})

test('refuted after a discharge: the re-judged refutation halts the loop', async () => {
  const sends: DischargerTactic[] = []
  const out = await runDeclaredLoop({
    initial: rejected(missingControl('principal')),
    plan: plan('header_contract', { kind: 'armed', modes: ['m'] }),
    tactics: brokerTable(sends, 'NeedAnonControl'),
    rejudge: async () => rejected(boundControl),
    onCounter: () => {},
  })
  assert.equal(out.end.kind, 'refuted')
  assert.deepEqual(sends, ['NeedAnonControl'])
})

test('a tactic the re-judged round re-opens is never discharged twice (structural termination)', async () => {
  const sends: DischargerTactic[] = []
  const out = await runDeclaredLoop({
    initial: rejected(missingControl('principal')),
    plan: plan('header_contract', { kind: 'armed', modes: ['m'] }),
    tactics: brokerTable(sends, 'NeedAnonControl'),
    rejudge: async () => rejected(missingControl('principal')),
    onCounter: () => {},
  })
  assert.deepEqual(out.end, { kind: 'no_progress', tactic: 'NeedAnonControl' })
  assert.deepEqual(sends, ['NeedAnonControl'])
})

test('the production table binds a broker by gate and persona pairing', () => {
  const idle = () => async () => ({ kind: 'sent' as const })
  const brokers = {
    anonControl: idle,
    freshRebracket: idle,
    roleDominanceWitness: idle,
    thirdTenantControl: idle,
    secondMetamorphicPair: idle,
    freshPersistenceRead: idle,
    unauthPrivateWitness: idle,
    siblingGuard: idle,
  }
  const boundOf = (p: AutoArmerPlan) => {
    const table = settlementTacticTableOf(brokers, p)
    return HOST_TACTICS.filter(t => table[t].kind === 'broker')
  }
  const armed = { kind: 'armed', modes: ['m'] } as const
  const pair = ['NeedSecondMetamorphicPair', 'NeedFreshPersistenceRead']
  const always = [...pair, 'NeedSiblingGuardWitness']
  assert.deepEqual(boundOf(plan('cross_tenant_read', armed)), [
    'NeedAnonControl',
    'NeedThirdTenantControl',
    'NeedFreshRebracket',
    ...always,
  ])
  // Its `read` mode judges only an anonymous probe.
  const anonRead = { ...plan('missing_authentication', armed), mode: 'read' }
  assert.deepEqual(boundOf(anonRead), [
    'NeedAnonControl',
    'NeedFreshRebracket',
    ...pair,
    'NeedUnauthPrivateWitness',
    'NeedSiblingGuardWitness',
  ])
  const off = { kind: 'declined', reason: 'kernel_consumes_no_anon_control' } as const
  assert.deepEqual(boundOf(plan('intra_tenant_rbac', off)), ['NeedRoleDominanceWitness', ...always])
  assert.deepEqual(
    settlementTacticTableOf(brokers, plan('intra_tenant_rbac', off)).NeedAnonControl,
    {
      kind: 'declined',
      reason: 'gate_declined',
    },
  )
})

type Miss = NonNullable<RoundExecutionResult['primitiveMiss']>
const tacticOf = (result: RoundExecutionResult, p: AutoArmerPlan): string => {
  const state = goalStateOf(result, p)
  return state.kind === 'open_goals'
    ? `${state.goals[0].source}:${state.goals[0].tactic}`
    : state.kind === 'refuted'
      ? state.refutation.kind
      : state.kind
}

test('a relayed primitive miss opens the goal its own typed move and primitive name', () => {
  const armed = { kind: 'armed', modes: ['m'] } as const
  const missed = (primitive: Miss['primitive'], nextMove: Miss['nextMove']) => ({
    ...rejected(),
    primitiveMiss: { ok: false, kind: 'primitive', primitive, reason: 'r', nextMove } as const,
  })
  const uncontrolled = missed('neg_control', 'witness_dimension_control')
  assert.equal(
    tacticOf(uncontrolled, plan('cross_tenant_read', armed)),
    'primitive_miss:NeedThirdTenantControl',
  )
  assert.equal(
    tacticOf(uncontrolled, plan('intra_tenant_rbac', armed)),
    'primitive_miss:NeedRoleDominanceWitness',
  )
  const write = plan('cross_tenant_write', armed)
  assert.equal(
    tacticOf(missed('typed_state_delta', 'redraw_host_entropy'), write),
    'primitive_miss:NeedFreshRebracket',
  )
  // A move only the script can make is never a host tactic.
  for (const llm of [
    missed('actor_entitlement', 'witness_dimension_control'),
    missed('oob_callback', 'redraw_host_entropy'),
    missed('spec', 'cite_projected_arms'),
    missed('premise_chain', 'reobserve_premise'),
  ])
    assert.equal(tacticOf(llm, write), 'llm_owned_move')
})

test('an UNSAT goal is keyed on its cause and the arms the kernel asks to re-witness', () => {
  const p = plan('cross_tenant_read', { kind: 'armed', modes: ['m'] })
  const goal = (cause: unknown, rewitness: readonly string[]) =>
    tacticOf(
      rejected({
        ...unsatOf(cause as Unsat['cause'], 'x'),
        edit: { path: [0], rewitness },
      } as Unsat),
      p,
    )
  const late = { kind: 'not_before', relation: 'after' }
  assert.equal(goal(late, ['probe', 'anon']), 'unsat:NeedAnonControl')
  assert.equal(goal(late, ['anon', 'probe']), 'unsat:NeedFreshRebracket')
  const unsealed = (arm: string) => goal({ kind: 'arm_unsealed', arm, fact: {} }, [arm])
  assert.equal(unsealed('anon'), 'unsat:NeedAnonControl')
  assert.equal(unsealed('ctrl'), 'unsat:NeedThirdTenantControl')
  assert.equal(unsealed('readback'), 'unsat:NeedFreshPersistenceRead')
  assert.equal(unsealed('create'), 'llm_owned_move')
  assert.equal(tacticOf(rejected(missingControl('operation')), p), 'llm_owned_move')
})

const read = (persona: string, pathAndQuery: string, status: 200 | 403): CalibrationRead => ({
  method: 'GET',
  pathAndQuery,
  persona,
  outcome: status === 200 ? 'served' : 'refused',
})

test('Galois: an object-scoped 403 with a single attested owner is object-ACL confounded', () => {
  const cal = calibrateRoleDominance({
    probePersona: 'member',
    reads: [read('member', '/api/docs/101', 403), read('alice', '/api/docs/101', 200)],
  })
  assert.deepEqual(
    [...cal.values()],
    [{ kind: 'object_acl_confounded', confound: { kind: 'owners_below_two', owners: ['alice'] } }],
  )
})

test('Galois: a refusal uniform across two distinct owners calibrates role dominance', () => {
  const cal = calibrateRoleDominance({
    probePersona: 'member',
    reads: [
      read('member', '/api/docs/101', 403),
      read('member', '/api/docs/202?view=full', 403),
      read('alice', '/api/docs/101', 200),
      read('bob', '/api/docs/202', 200),
    ],
  })
  assert.deepEqual(
    [...cal.values()],
    [{ kind: 'calibrated', basis: 'uniform_multi_owner', owners: ['alice', 'bob'] }],
  )
})

test('Galois: the probe persona served one instance confounds the template (per-object refusal)', () => {
  const cal = calibrateRoleDominance({
    probePersona: 'member',
    reads: [
      read('member', '/api/docs/101', 403),
      read('member', '/api/docs/303', 200),
      read('alice', '/api/docs/101', 200),
      read('bob', '/api/docs/101', 200),
    ],
  })
  assert.deepEqual(
    [...cal.values()],
    [
      {
        kind: 'object_acl_confounded',
        confound: { kind: 'probe_served_instance', path: '/api/docs/303' },
      },
    ],
  )
})

test('Galois: an object-unscoped 403 always calibrates; mutating 403s are never calibrated', () => {
  const cal = calibrateRoleDominance({
    probePersona: 'member',
    reads: [
      read('member', '/api/admin/audit', 403),
      { method: 'DELETE', pathAndQuery: '/api/teams', persona: 'member', outcome: 'refused' },
    ],
  })
  assert.deepEqual(
    [...cal.entries()],
    [['GET /api/admin/audit', { kind: 'calibrated', basis: 'object_unscoped' }]],
  )
})
