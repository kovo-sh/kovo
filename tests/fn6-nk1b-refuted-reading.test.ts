/**
 * C-33: what one rejected attempt says about the attempts beside it. A defect of the attempt itself (`attempt_defect`,
 * `script_defect`) drops that attempt alone; a safe target (`target_safe`) and a tainted object (`provenance_taint`)
 * still suppress every sibling attempt and export the wire veto. An entitled actor (`actor_entitled`) refutes its own
 * attempts, never a lower-ranked persona's claim.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { KernelInputSnapshotV1 } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import {
  createWireLeadAccumulator,
  selectWireLeads,
  type WireLeadSelection,
} from '../src/server/verify/leads/lead-admission.ts'
import { ORACLE_REJECT_CODE_REGISTRIES } from '../src/server/verify/leads/reject-codes/registry.ts'
import {
  classifyKernelRejectCode,
  integrityReadingOf,
  isKernelRefutation,
  refutedReadingOf,
} from '../src/server/verify/leads/reject-lattice.ts'
import { CANARY_ABSENT, ownerSighted } from './helpers/wire-veto-intake.ts'

const ADMIT = 'missing_role_restriction_premise'
const ITEM = '/api/items/7'

interface Attempt {
  readonly code: string
  readonly oracle?: string
  readonly path?: string
  readonly persona?: string
  readonly custody?: 'host_gap' | 'kernel_direct'
}

/** SYNTHETIC: a sealed, kernel-rejected attempt whose authenticated probe was served, its anonymous twin refused. */
function attempt(id: string, a: Attempt): { id: string; snapshot: KernelInputSnapshotV1 } {
  const { code, oracle = 'access_control', path = ITEM, persona = 'member_a', custody } = a
  const fact = (exchangeId: string, seq: number, actorPersona: string | null, status: number) => ({
    exchangeId,
    seq,
    origin: 'http://app-a.test',
    method: 'GET',
    path,
    actorPersona,
    actorTenant: actorPersona === null ? null : 'tenant-a',
    status,
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: '{"id":7,"total":12}',
  })
  const snapshot = {
    schemaVersion: 1,
    oracle,
    opId: null,
    outcome: 'rejected',
    reasonCode: code,
    failedStage: null,
    facts: [fact(`${id}-probe`, 1, persona, 200), fact(`${id}-anon`, 2, null, 401)],
    personas: [],
    canaries: [],
    policyPremise: null,
    verdict: { confirmed: false, reasonCode: code, rejectedBy: code, reason: code },
    claims: { probe: `${id}-probe`, anonControls: [`${id}-anon`], controls: [], transcript: null },
    ...(custody === undefined ? {} : { custody }),
  }
  const sealed = snapshot as unknown as KernelInputSnapshotV1
  return { id, snapshot: code === CANARY_ABSENT ? ownerSighted(sealed) : sealed }
}

const select = (...attempts: readonly Attempt[]): WireLeadSelection =>
  selectWireLeads({ rows: attempts.map((a, i) => attempt(`k${i}`, a)), confirmed: [] })
const vetoesOf = (s: WireLeadSelection): readonly string[] => s.wireVetoes.map(v => v.vulnClass)

const RBAC_TARGET_SAFE = [
  'public_operation_veto',
  'probe_names_entitlement',
  'probe_names_self',
  'visibility_public_operation_veto',
  'visibility_no_r_unique_leak_leaf',
  'readback_no_state_delta',
  'readback_marker_not_observed',
]
const ACTOR_ENTITLED = [
  'actor_role_not_below_required',
  'authority_twin_mass_assign_elevated_writer_role_dependent_premise',
]
const ATTEMPT_DEFECTS = [
  'csrf_bypass_state_not_persisted',
  'prerequisite_omission_state_not_persisted',
  'mutation_canary_not_sent_by_attacker',
  'readback_marker_not_submitted',
  'same_principal',
]
const SCRIPT_DEFECTS = ['invalid_privileged_control', 'sandbox_api_misuse', 'unknown_persona']
const TAINTS = [
  'canary_present_before_probe',
  'canary_provenance_tainted',
  'mutation_canary_provenance_tainted',
  'readback_marker_provenance_tainted',
]

test('TP twin: a defective attempt never poisons the sound attempt beside it, in either order', () => {
  for (const code of [...ATTEMPT_DEFECTS, ...SCRIPT_DEFECTS]) {
    for (const oracle of ['access_control', 'tenancy_canary']) {
      const [defect, sound] = [
        { code, oracle },
        { code: ADMIT, oracle },
      ]
      for (const attempts of [
        [defect, sound],
        [sound, defect],
      ]) {
        const s = select(...attempts)
        assert.deepEqual(
          s.leads.map(l => l.reasonCode),
          [ADMIT],
          code,
        )
        assert.deepEqual(vetoesOf(s), [], code)
        assert.equal(s.refutingCapsules, 0, code)
      }
    }
  }
})

test('a defective attempt alone is still no lead, vetoes nothing and refutes nothing', () => {
  for (const code of [...ATTEMPT_DEFECTS, ...SCRIPT_DEFECTS]) {
    const s = select({ code })
    assert.deepEqual(s.leads, [], code)
    assert.deepEqual(vetoesOf(s), [], code)
    assert.equal(s.refutingCapsules, 0, code)
  }
})

test('clean twin: a target-safe refutation suppresses its siblings and vetoes, alone or beside them', () => {
  for (const code of [...RBAC_TARGET_SAFE, 'canary_absent_from_probe_data', 'public_resource']) {
    for (const attempts of [[{ code }], [{ code }, { code: ADMIT }], [{ code: ADMIT }, { code }]]) {
      const s = select(...attempts)
      assert.deepEqual(s.leads, [], code)
      assert.deepEqual(vetoesOf(s), ['access_control'], code)
    }
    // It speaks for its own oracle, persona and object alone.
    for (const other of [
      { oracle: 'tenancy_canary' },
      { persona: 'member_b' },
      { path: '/api/items/8' },
    ])
      assert.equal(select({ code }, { code: ADMIT, ...other }).leads.length, 1, code)
  }
})

test('TP twin: a lone entitled actor or defective readback exports no veto against a lower-role claim', () => {
  for (const code of [...ACTOR_ENTITLED, ...ATTEMPT_DEFECTS]) {
    for (const custody of [undefined, 'kernel_direct'] as const) {
      const lone = custody === undefined ? { code } : { code, custody }
      assert.deepEqual(vetoesOf(select(lone)), [], code)
      // A lower-ranked persona's own attempt on the same object stays a lead.
      const s = select({ ...lone, persona: 'admin_a' }, { code: ADMIT })
      assert.equal(s.leads.length, 1, code)
      assert.deepEqual(vetoesOf(s), [], code)
    }
  }
})

test('clean twin: an entitled actor still suppresses its own other attempts on the object', () => {
  for (const code of ACTOR_ENTITLED) {
    for (const attempts of [
      [{ code }, { code: ADMIT }],
      [{ code: ADMIT }, { code }],
    ])
      assert.deepEqual(select(...attempts).leads, [], code)
    assert.equal(select({ code }, { code: ADMIT, path: '/api/items/8' }).leads.length, 1, code)
  }
})

test('clean twin: a provenance taint suppresses the siblings of every oracle and exports their veto', () => {
  for (const code of TAINTS) {
    for (const oracle of ['access_control', 'tenancy_canary']) {
      const s = select({ code }, { code: ADMIT, oracle })
      assert.deepEqual(s.leads, [], code)
      assert.deepEqual(vetoesOf(s), [oracle], code)
    }
    // Broken evidence alone shows nothing safe; the taint stays on its own object.
    assert.deepEqual(vetoesOf(select({ code })), [], code)
    assert.equal(select({ code }, { code: ADMIT, path: '/api/items/8' }).leads.length, 1, code)
  }
})

test('a host gap refutes nothing; a kernel-judged round sealed outside the codec refutes like any other', () => {
  const code = 'canary_absent_from_probe_data'
  assert.deepEqual(vetoesOf(select({ code, custody: 'host_gap' })), [])
  assert.deepEqual(vetoesOf(select({ code, custody: 'kernel_direct' })), ['access_control'])
  for (const [custody, leads] of [
    ['host_gap', 1],
    ['kernel_direct', 0],
  ] as const)
    assert.equal(select({ code, custody }, { code: ADMIT }).leads.length, leads, custody)
})

test('every registered code reads as its table says, and stays classified as before', () => {
  for (const r of ORACLE_REJECT_CODE_REGISTRIES) {
    for (const [code, reading] of Object.entries(r.refuted)) {
      assert.equal(refutedReadingOf(code), reading, code)
      assert.equal(isKernelRefutation(code), true, code)
    }
    for (const [code, reading] of Object.entries({ ...r.kernel, ...r.host })) {
      if (reading !== 'script_defect' && reading !== 'provenance_taint') continue
      assert.equal(integrityReadingOf(code), reading, code)
      assert.equal(classifyKernelRejectCode(code), 'integrity', code)
    }
  }
  for (const code of RBAC_TARGET_SAFE) assert.equal(refutedReadingOf(code), 'target_safe', code)
  for (const code of ACTOR_ENTITLED) assert.equal(refutedReadingOf(code), 'actor_entitled', code)
  for (const code of ATTEMPT_DEFECTS) assert.equal(refutedReadingOf(code), 'attempt_defect', code)
  for (const code of TAINTS) assert.equal(integrityReadingOf(code), 'provenance_taint', code)
  // A protocol-state runtime prefix reads like its literal; an unknown code speaks for itself alone.
  assert.equal(refutedReadingOf('serial_twin_race_parallel_within_limit'), 'target_safe')
  assert.equal(refutedReadingOf('no_such_code'), 'attempt_defect')
  assert.equal(integrityReadingOf('no_such_code'), 'script_defect')
})
