/**
 * W0-econ (<5s, $0): the `economic_conservation` prove contract is generated from the kernel's exported `ECON_ROLES`,
 * with zero kernel edits.
 *   1. The v8 registry row's role fields + short id synonyms ARE `ECON_ROLES`, its worked example carries them, and
 *      `--dry-run` resolves the family to a ready contract (previously: "registers no mode row").
 *   2. The `kovo.bind` readback slots are the `ECON_ROLES` fields plus their `control<Role>` calibration twins;
 *      settlement forwards each tag verbatim as the kernel role field, and the twins on the kernel's `control` arm
 *      (the arm a literal `role:'control'` tag already grants), never as a denied negative control.
 *   3. Every kernel `checkRecord` code over the `ECON_ROLES` labels is registered: missing / empty ->
 *      `flash_suppliable`, unsigned / invalid -> `integrity` (a signature failure is never retryable evidence).
 *   4. Clean twin (0 FP): settlement-armed control readbacks calibrate the `quantity_conservation` ceiling, a vulnerable
 *      over-admission confirms, its conserving clean twin and an arm-less (probe-arm) or reordered window reject.
 *   5. KIS scenario capsules of `economic_conservation` round-trip through `kis-extended-capsules.ts` hydration to the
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
import {
  evaluateLegacyEquationConservation,
  type HostSignedRecord,
} from '../src/server/v8-oracle-families.ts'
import { hydrateV8OracleInput, type HydratableEntry } from '../src/server/v8-oracle-hydrate.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'
import { ECON_CONSERVATION_ROWS } from '../src/server/verify/coding-prove/oracle-spec-v8-rows.ts'
import {
  ECON_CONTROL_READBACK_ROLES,
  ECON_READBACK_ROLES,
} from '../src/server/verify/coding-prove/prove-econ-slot-roles.ts'
import {
  applyProveBindCall,
  newProveRoundBindings,
  SINGLE_SLOTS,
} from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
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

describe('kovo.bind econ readback slots -> kernel role fields and arms', () => {
  it('exposes every ECON_ROLES field and its control twin as a single slot', () => {
    for (const role of [...ECON_READBACK_ROLES, ...ECON_CONTROL_READBACK_ROLES])
      assert.ok(SINGLE_SLOTS.has(role), role)
    assert.ok(!SINGLE_SLOTS.has('tolerance'), 'no tolerance relaxation slot')
  })

  it('binds the four slots, forwards each as its role field; twins ride the control arm, never a negative control', () => {
    const exchanges = ['c-base', 'c-fin', 'v-base', 'v-fin'].map((id, i) => recorded(id, i + 1))
    const bindings = newProveRoundBindings()
    applyProveBindCall(bindings, exchanges, {
      [CTL_BASE]: 'c-base',
      [CTL_FIN]: { exchangeId: 'c-fin' },
      [BASE]: 'v-base',
      [FIN]: 'v-fin',
    })
    assert.equal(bindings.explicit, true)
    const ev = collectTerminalEvidence(
      exchanges.map(e => terminal(e.exchangeId, e.status, e.roleTag)),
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

// --- 4. clean twin: settlement arms -> kernel quantity_conservation ---------------------------------------------

const entry = (
  id: string,
  seq: number,
  step: { method: string; status?: number; json: unknown },
  extra: Partial<HydratableEntry> = {},
): HydratableEntry => ({
  exchangeId: id,
  seq,
  timestampMs: 1000 + seq * 100,
  actorPersona: 'member_a',
  hostSignature: SIG,
  step: {
    arm: 'probe',
    status: 200,
    actor: { handle: 'member_a', role: 'member', tenant: 'org_a' },
    pathAndQuery: step.method === 'GET' ? '/v1/workspace' : '/v1/workspace/invites',
    route: step.method === 'GET' ? '/v1/workspace' : '/v1/workspace/invites',
    ...step,
  },
  ...extra,
})

/**
 * A serial control window (one admitted invite, one refused) then a concurrent burst of two invites. `finalSeats` 8
 * over-admits (vulnerable); 7 conserves the calibrated ceiling (clean twin). `tags` are the script's role tags.
 */
function settle(finalSeats: number, tags: Readonly<Record<string, string>>, armTwins = true) {
  const es = [
    entry('c-base', 1, { method: 'GET', json: { seatsUsed: 5 } }),
    entry('c-inv', 2, { method: 'POST', json: { invited: true } }),
    entry('c-inv2', 3, { method: 'POST', status: 409, json: { error: 'seat_limit' } }),
    entry('c-fin', 4, { method: 'GET', json: { seatsUsed: 6 } }),
    entry('v-base', 5, { method: 'GET', json: { seatsUsed: 6 } }),
    ...[6, 7].map(i =>
      entry(`v-inv-${i}`, i, { method: 'POST', json: { invited: true } }, { raceBatchId: 'rb' }),
    ),
    entry('v-fin', 8, { method: 'GET', json: { seatsUsed: finalSeats } }),
  ]
  const ev = collectTerminalEvidence(
    es.map(e => terminal(e.exchangeId, e.step.status ?? 200, tags[e.exchangeId])),
    () => true,
    () => null,
  )
  const armed = es.map(e => {
    const twin = ECON_CONTROL_READBACK_ROLES.some(r => r === tags[e.exchangeId])
    const arm = twin && !armTwins ? undefined : ev.armOverrides.get(e.exchangeId)
    return arm === undefined ? e : { ...e, step: { ...e.step, arm } }
  })
  const raw = {
    ...ev.roleBindings,
    equation: 'quantity_conservation',
    quantitySelector: '$.seatsUsed',
    actions: ['v-inv-6', 'v-inv-7'],
  }
  const idx = { entriesById: new Map(armed.map(e => [e.exchangeId, e])) }
  const hydrated = hydrateV8OracleInput('economic_conservation', raw, idx, SIG)
  return { hydrated, verdict: evaluateLegacyEquationConservation(hydrated as never) }
}

const SCRIPT_TAGS: Readonly<Record<string, string>> = {
  'c-base': CTL_BASE,
  'c-inv': 'control',
  'c-inv2': 'control',
  'c-fin': CTL_FIN,
  'v-base': BASE,
  'v-fin': FIN,
}

describe('clean twin (0 FP): control twins calibrate the kernel quantity_conservation ceiling', () => {
  it('vulnerable over-admission confirms through the settlement-armed control window', () => {
    const { hydrated, verdict } = settle(8, SCRIPT_TAGS)
    assert.equal(hydrated.controlDelta, 1, 'the serial control admitted exactly one seat')
    assert.equal(verdict.satisfied, true, verdict.reason)
  })

  it('clean twin: a burst that conserves the calibrated ceiling never confirms', () => {
    const { hydrated, verdict } = settle(7, SCRIPT_TAGS)
    assert.equal(hydrated.controlDelta, 1)
    assert.equal(verdict.satisfied, false, verdict.reason)
  })

  it('without the control arm (twins on the transcript probe arm) the ceiling never calibrates: fail closed', () => {
    const { hydrated, verdict } = settle(8, SCRIPT_TAGS, false)
    assert.equal(hydrated.controlDelta, undefined)
    assert.equal(verdict.satisfied, false)
  })

  it('swapping the windows (attack reads tagged as the control twins) never calibrates', () => {
    const { hydrated, verdict } = settle(8, {
      ...SCRIPT_TAGS,
      'c-base': BASE,
      'c-fin': FIN,
      'v-base': CTL_BASE,
      'v-fin': CTL_FIN,
    })
    assert.equal(hydrated.controlDelta, undefined)
    assert.equal(verdict.satisfied, false)
  })
})

// --- 5. KIS economic_conservation capsule replay ----------------------------------------------------------------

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
