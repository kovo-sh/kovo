/**
 * KOVO-NEXT-P4 Rung-1 (<5s, $0, no network) pins:
 *   - the `OpenGoal` tactic loop discharges `NeedAnonControl` / `NeedRoleDominanceWitness` to `qed` through the
 *     caller's re-judge only, halts at once on `refuted` (a control that bound on the claimed dimension), and never
 *     re-dispatches a tactic it already discharged; a universal candidate's table (shared transcript) declines every
 *     tactic;
 *   - Active Galois RBAC calibration (Object-ACL Separation): object-scoped `403`s calibrate role dominance only when
 *     uniform across >= 2 distinct attested owners; object-unscoped ones always calibrate.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { AutoArmerPlan } from '../src/server/verify/coding-prove/auto-armer/types.ts'
import {
  calibrateRoleDominance,
  type CalibrationRead,
} from '../src/server/verify/coding-prove/galois-rbac-calibration.ts'
import {
  goalStateOf,
  runOpenGoalTactics,
  settlementTacticTableOf,
  type HostTactic,
  type HostTacticTable,
} from '../src/server/verify/coding-prove/opengoal-tactic-engine.ts'
import type { RoundExecutionResult } from '../src/server/verify/coding-prove/prove-round-state.ts'

const SHARED = { kind: 'shared_transcript' } as const
const HOST_TACTICS = Object.keys(
  settlementTacticTableOf(SHARED, {
    kind: 'unrouted',
    oracle: 'x',
    mode: undefined,
    anonControl: { kind: 'declined', reason: 'unrouted_script_bound_controls' },
  }),
) as HostTactic[]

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

function brokerTable(sends: HostTactic[], only: HostTactic): HostTacticTable {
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
  return Object.fromEntries(entries) as HostTacticTable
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
    const sends: HostTactic[] = []
    let rejudged = 0
    const { seen, onCounter } = counterSink()
    const out = await runOpenGoalTactics({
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
  const sends: HostTactic[] = []
  let rejudged = 0
  const out = await runOpenGoalTactics({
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
  const sends: HostTactic[] = []
  const out = await runOpenGoalTactics({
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
  const sends: HostTactic[] = []
  const out = await runOpenGoalTactics({
    initial: rejected(missingControl('principal')),
    plan: plan('header_contract', { kind: 'armed', modes: ['m'] }),
    tactics: brokerTable(sends, 'NeedAnonControl'),
    rejudge: async () => rejected(missingControl('principal')),
    onCounter: () => {},
  })
  assert.deepEqual(out.end, { kind: 'no_progress', tactic: 'NeedAnonControl' })
  assert.deepEqual(sends, ['NeedAnonControl'])
})

test('a universal candidate (shared transcript) binds no broker: the loop halts declined', async () => {
  const p = plan('intra_tenant_rbac', {
    kind: 'declined',
    reason: 'kernel_consumes_no_anon_control',
  })
  const table = settlementTacticTableOf(SHARED, p)
  assert.deepEqual(table.NeedRoleDominanceWitness, {
    kind: 'declined',
    reason: 'shared_transcript',
  })
  assert.deepEqual(table.NeedAnonControl, { kind: 'declined', reason: 'gate_declined' })
  assert.ok(HOST_TACTICS.every(t => table[t].kind === 'declined'))
  let rejudged = 0
  const out = await runOpenGoalTactics({
    initial: rejected(missingControl('principal')),
    plan: p,
    tactics: table,
    rejudge: async () => {
      rejudged += 1
      return confirmed
    },
    onCounter: () => {},
  })
  assert.deepEqual(out.end, {
    kind: 'declined',
    tactic: 'NeedRoleDominanceWitness',
    reason: 'shared_transcript',
  })
  assert.equal(rejudged, 0)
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
