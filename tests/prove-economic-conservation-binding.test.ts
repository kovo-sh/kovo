/**
 * W0-econ (<5s, $0): the `economic_conservation` prove contract is generated from the kernel's exported `ECON_ROLES`,
 * with zero kernel edits.
 *   1. The v8 registry row's role fields + short id synonyms ARE `ECON_ROLES`, its worked example carries them, and
 *      `--dry-run` resolves the family to a ready contract (previously: "registers no mode row").
 *   2. The readback slots are the `ECON_ROLES` fields plus their `control<Role>` calibration twins;
 *      settlement forwards each tag verbatim as the kernel role field, and the twins on the kernel's `control` arm
 *      (the arm a literal `role:'control'` tag already grants), never as a denied negative control.
 *   3. Every kernel `checkRecord` code over the `ECON_ROLES` labels is registered: missing / empty ->
 *      `flash_suppliable`, unsigned / invalid -> `integrity` (a signature failure is never retryable evidence).
 *   4. KIS scenario capsules of `economic_conservation` round-trip through `kis-extended-capsules.ts` hydration to the
 *      live verdict, and every reject reason they carry is a registered code.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import '../src/server/terminal-oracle-registry.ts'
import {
  createHostVerifiedExchangeWitness,
  createKernel,
  type EconomicConservationInput,
} from '../src/server/kernel/index.ts'
import { checkRecord } from '../src/server/kernel/oracles/family-2.ts'
import { checkConservationWindow } from '../src/server/kernel/oracles/family-3.ts'
import { ECON_ROLES } from '../src/server/kernel/support/hydrate-3.ts'
import {
  sealWitnessedWireExchange,
  type WitnessedWireExchange,
} from '../src/server/kernel/wire-leaves.ts'
import type { HostSignedRecord } from '../src/server/v8-oracle-families.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { ECON_CONSERVATION_ROWS } from '../src/server/verify/coding-prove/oracle-spec-v8-rows.ts'
import {
  ECON_CONTROL_READBACK_ROLES,
  ECON_READBACK_ROLES,
} from '../src/server/verify/coding-prove/prove-econ-slot-roles.ts'
import {
  isNamedControlSlot,
  SINGLE_SLOTS,
} from '../src/server/verify/coding-prove/prove-explicit-binding-keys.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  collectTerminalEvidence,
  type TerminalEvidenceExchange,
} from '../src/server/verify/coding-prove/prove-terminal-evidence.ts'
import {
  classifyKernelRejectCode,
  isClassifiedRejectCode,
} from '../src/server/verify/leads/reject-lattice.ts'
import {
  captureScenarioSnapshot,
  evaluateScenarioSnapshot,
  scenarioCapsuleParses,
  type KisScenarioEvaluation,
  type KisScenarioSnapshotV1,
} from '../src/server/verify/replay/kis-extended-capsules.ts'
import { dryRunContract, registryExampleContractGaps } from './helpers/example-contract-check.ts'

const SIG = 'host-sig-0123456789abcdef'
const [BASE, FIN] = ECON_READBACK_ROLES as readonly [string, string]
const [CTL_BASE, CTL_FIN] = ECON_CONTROL_READBACK_ROLES as readonly [string, string]

/** The route's bound-readback mode row (its other row is the race-twins mode). */
const econSpec = () => {
  const route = resolveOracleRoute('economic_conservation')
  assert.ok(route, 'economic_conservation is a registered route')
  const readback = route.spec.modes.filter(m => m.requiredRoles.length > 0)
  const [mode, ...rest] = readback
  assert.ok(mode, 'economic_conservation registers a readback mode row')
  assert.equal(rest.length, 0)
  return mode
}

describe('economic_conservation contract row is generated from ECON_ROLES', () => {
  it('role fields, short id synonyms and the control twins are the kernel ECON_ROLES', () => {
    const m = econSpec()
    assert.deepEqual(
      m.requiredRoles,
      ECON_ROLES.map(([role]) => role),
    )
    assert.deepEqual(m.optionalRoles, ['controlBaselineReadback', 'controlFinalReadback'])
    for (const [role, short] of ECON_ROLES) {
      assert.ok(m.roleAliases[role]?.includes(short), `${role} accepts ${short}`)
      assert.ok(m.roleAliases[role]?.includes(`${role}ExchangeId`), `${role}ExchangeId`)
    }
    assert.deepEqual(
      ECON_CONSERVATION_ROWS.map(r => r.kernelSubRule),
      ['role_inferred'],
    )
    assert.deepEqual(registryExampleContractGaps(m), { missingRoles: [], missingMints: [] })
  })

  it('--dry-run resolves the family to a ready contract (no "registers no mode row")', async () => {
    const out = await dryRunContract({
      oracle: 'economic_conservation',
      script: econSpec().exampleScript,
    })
    assert.equal(out.ready, true, out.lines.join(' | '))
  })
})

const recorded = (exchangeId: string, seq: number): RecordedProveExchange => ({
  exchangeId,
  seq,
  origin: 'http://127.0.0.1:1',
  method: 'GET',
  path: '/v1/workspace',
  pathAndQuery: '/v1/workspace',
  query: {},
  rawRequestUrl: '/v1/workspace',
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: {},
  responseBody: '',
  responseJson: undefined,
  actorPersona: 'member_a',
  actorTenant: 'org_a',
  actorRole: null,
  credentialFingerprint: 'fp-member-a',
  usedHandles: [],
})
const terminal = (
  exchangeId: string,
  status: number,
  roleTag: string | undefined,
): TerminalEvidenceExchange => ({
  exchangeId,
  origin: 'http://127.0.0.1:1',
  method: 'GET',
  pathAndQuery: '/v1/workspace',
  status,
  actorPersona: 'member_a',
  actorRole: null,
  roleTag,
})

describe('econ readback slots -> kernel role fields and arms', () => {
  it('exposes every ECON_ROLES field and its control twin as a single slot', () => {
    for (const role of [...ECON_READBACK_ROLES, ...ECON_CONTROL_READBACK_ROLES])
      assert.ok(SINGLE_SLOTS.has(role) && isNamedControlSlot(role), role)
    assert.ok(!SINGLE_SLOTS.has('tolerance'), 'no tolerance relaxation slot')
  })

  it('forwards each of the four slots as its role field; twins ride the control arm, never a negative control', () => {
    const slots = [
      ['c-base', CTL_BASE],
      ['c-fin', CTL_FIN],
      ['v-base', BASE],
      ['v-fin', FIN],
    ] as const
    const ev = collectTerminalEvidence(
      slots.map(([id, slot]) => terminal(id, 200, slot)),
      () => true,
      () => null,
    )
    assert.deepEqual(ev.roleBindings, {
      [CTL_BASE]: 'c-base',
      [CTL_FIN]: 'c-fin',
      [BASE]: 'v-base',
      [FIN]: 'v-fin',
    })
    assert.equal(ev.armOverrides.get('c-base'), 'control')
    assert.equal(ev.armOverrides.get('c-fin'), 'control')
    assert.equal(ev.armOverrides.has('v-base'), false, 'the attack window keeps the transcript arm')
    assert.equal(ev.armOverrides.has('v-fin'), false)
    assert.deepEqual(ev.negativeControlIds, [])
    // The arm is exactly the one a literal `role:'control'` tag grants (no new fact-graph control capability).
    const lit = collectTerminalEvidence(
      [terminal('c', 200, 'control')],
      () => true,
      () => null,
    )
    assert.equal(lit.armOverrides.get('c'), ev.armOverrides.get('c-base'))
    // A twin tag on a denied read still never becomes a denied negative control (only `role:'control'` does).
    const denied = collectTerminalEvidence(
      [terminal('d', 403, CTL_BASE)],
      () => true,
      () => null,
    )
    assert.deepEqual(denied.negativeControlIds, [])
  })
})

describe('checkRecord reject codes over ECON_ROLES are registered', () => {
  const ok: HostSignedRecord = { id: 'r1', hostSignature: SIG, timestampMs: 1_000 }
  const reject = () => false
  /** [defect, record, host signature verifier, expected lattice class]. */
  const defects = [
    ['missing', null, undefined, 'flash_suppliable'],
    ['empty', { ...ok, id: '' }, undefined, 'flash_suppliable'],
    ['unsigned', { ...ok, hostSignature: '' }, undefined, 'integrity'],
    ['timestamp', { ...ok, timestampMs: 0 }, undefined, 'integrity'],
    ['signature', ok, reject, 'integrity'],
  ] as const

  it('every kernel-emitted code over each ECON_ROLES label classifies (missing/empty suppliable, else integrity)', () => {
    let checked = 0
    for (const [role] of ECON_ROLES) {
      const label = [...role].map(c => (c >= 'A' && c <= 'Z' ? `_${c.toLowerCase()}` : c)).join('')
      for (const [kind, rec, verify, cls] of defects) {
        const code = checkRecord(rec, label, verify)
        assert.ok(code, `${role}/${kind} rejects`)
        assert.equal(isClassifiedRejectCode(code), true, code)
        assert.equal(classifyKernelRejectCode(code), cls, code)
        checked += 1
      }
    }
    assert.equal(checked, ECON_ROLES.length * defects.length)
    assert.equal(checkRecord(ok, 'x'), null, 'a well-formed record passes')
  })

  it('the Run-2 conservation-window reject is a registered host-suppliable code, never unknown', () => {
    const code = checkConservationWindow({
      baselineReadback: undefined as never,
      finalReadback: ok,
      actions: [ok],
    })
    assert.equal(code, 'missing_baseline_readback_record')
    assert.equal(classifyKernelRejectCode(code), 'flash_suppliable')
  })
})

// --- 4. KIS economic_conservation capsule replay ----------------------------------------------------------------

const kernel = createKernel()
const BUYER = {
  origin: 'https://app.target.test',
  principal: 'buyer',
  credentialFingerprint: 'fp-b',
}
const JSON_H = { 'content-type': 'application/json' }
const wire = (w: string, e: Omit<WitnessedWireExchange, 'hostWitness'>): WitnessedWireExchange =>
  sealWitnessedWireExchange({ ...e, hostWitness: createHostVerifiedExchangeWitness(w) })
const read = (w: string, seq: number, balance: number) =>
  wire(w, {
    ...BUYER,
    seq,
    method: 'GET',
    path: '/api/wallet',
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_H,
    responseBody: JSON.stringify({ wallet: { balance } }),
  })
const debit = (w: string, seq: number) =>
  wire(w, {
    ...BUYER,
    seq,
    method: 'POST',
    path: '/api/wallet/debit',
    status: 200,
    requestHeaders: JSON_H,
    responseHeaders: JSON_H,
    requestBody: JSON.stringify({ amount: 10 }),
    responseBody: JSON.stringify({ ok: true }),
  })
/** Serial twin debits 10 twice (100 -> 80); the burst's two settled debits leave `burstEnd` (90 = lost update). */
const conservation = (burstEnd: number): EconomicConservationInput => ({
  leafPath: 'json:$.wallet.balance',
  zeroInterveningMutations: true,
  serialTwin: {
    before: read('s-b', 1, 100),
    mutations: [debit('s-m0', 2), debit('s-m1', 3)],
    after: read('s-a', 4, 80),
  },
  concurrentBurst: {
    concurrency: 2,
    before: read('b-b', 10, 100),
    mutations: [debit('b-m0', 11), debit('b-m1', 12)],
    after: read('b-a', 13, burstEnd),
  },
})
const live = (input: EconomicConservationInput): KisScenarioEvaluation => ({
  family: 'economic_conservation',
  input,
  verdict: kernel.evaluateUniversalImpact({ oracle: 'economic_conservation', input }),
})

describe('KIS economic_conservation capsules replay through kis-extended-capsules hydration', () => {
  it('a persisted capsule re-hydrates to the live verdict; every reject reason is registered', () => {
    const outcomes = [90, 80].map(end => {
      const e = live(conservation(end))
      const snap = JSON.parse(JSON.stringify(captureScenarioSnapshot(e))) as KisScenarioSnapshotV1
      assert.equal(scenarioCapsuleParses(snap as never), true)
      const replay = evaluateScenarioSnapshot(kernel, snap)
      assert.equal(replay.confirmed, e.verdict.confirmed)
      const liveCode = e.verdict.confirmed ? null : e.verdict.rejectedBy
      assert.equal(replay.reasonCode, liveCode)
      if (liveCode !== null) assert.equal(isClassifiedRejectCode(liveCode), true, liveCode)
      return replay.confirmed
    })
    assert.deepEqual(
      outcomes,
      [true, false],
      'lost update confirms; its conserving clean twin rejects',
    )
  })
})
