/**
 * QA P1 class flush (`infra-e67052aa92`): a clean-twin fuzzer lane that ran but exercised nothing is VACUOUS (exit 2),
 * never `OK` (exit 0). Before the fix `settleFuzzerRun` (then inline in `main`) only failed a vacuous relational model
 * check and a zero-applied fuzz, so three lanes passed vacuously:
 *
 * 1. the DB-Ownership & Frame-Stability sub-cube with 0 realized cells (or an axis value no seed realized);
 * 2. the Auth-Lifecycle invariants with 0 checked invariants (or one invariant, e.g. `403_revocation`, no seed realized);
 * 3. a full run whose twin-cell scenario seeds got 0 applied mutants while corpus seeds alone carried `appliedCount`;
 * 4. the DB-create sub-cube with 0 seeds, 0 realized cells, or a Family M variant point no seed realized alone.
 *
 * 5. a bounded-model-checker run in which a family checked or declared nothing, left a cell unrealized, lost a true
 *    positive or a declared reject guard, was rejected before any guard judged it or by another guard than its facts
 *    name, or holds a stale known-live pin.
 *
 * Each case below drives the real exit logic with the minimal report that reproduces the blind spot; the full in-process
 * `main` run in `tests/kernel-clean-twin-fuzzer.test.ts` proves this tree stays OK and non-vacuous on every gated lane.
 * Skipped DB-frame / lifecycle baselines (silently dropped before) are reported.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { type FuzzerRun, settleFuzzerRun } from '../scripts/kernel-clean-twin-fuzzer.mts'
import { type BmcFamilyReport, bmcSuiteReportOf } from '../scripts/lib/clean-twin-bmc.mts'
import type { FuzzReport } from '../scripts/lib/clean-twin-mutator.mts'
import type {
  DbFrameReport,
  LifecycleReport,
  ModelReport,
} from '../scripts/lib/clean-twin-model-checker.mts'
import type { DbCreateCubeReport } from '../scripts/lib/clean-twin-model-dbcreate.mts'

const SCENARIO = 'tests/parity/tp-scenarios/app-a.json#intra_tenant_rbac.0'
const CORPUS = 'tests/parity/corpus/app-b.json'

const fuzz = (applied: FuzzReport['applied']): FuzzReport => ({
  fixtures: 2,
  skippedBaselines: [],
  appliedCount: applied.length,
  applied,
  skipped: [],
  counterexamples: [],
})
const model: ModelReport = {
  seeds: 1,
  cells: 1024,
  skippedBaselines: [],
  realized: 4,
  unrealized: 0,
  checked: 4,
  evaluations: 4,
  unrealizedValues: [],
  counterexamples: [],
}
const dbFrame: DbFrameReport = {
  seeds: 2,
  cells: 48,
  skippedBaselines: [],
  realized: 70,
  unrealized: 24,
  evaluations: 72,
  unrealizedValues: [],
  knownLive: [],
  staleKnownLive: [],
  counterexamples: [],
}
const lifecycle: LifecycleReport = {
  seeds: 3,
  checked: 3,
  unrealized: 0,
  skippedBaselines: [],
  unrealizedInvariants: [],
  counterexamples: [],
}
const dbCreate: DbCreateCubeReport = {
  seeds: 1,
  arms: 12,
  points: 23,
  cells: 89,
  skippedBaselines: [],
  realized: 85,
  unrealized: 4,
  unrealizedPoints: [],
  counterexamples: [],
}
const bmcFamily: BmcFamilyReport = {
  family: 'jwt_auth',
  checked: 5,
  enumeratedTpConfirmed: 1,
  enumeratedTpRejected: [],
  indeterminateCells: 0,
  unrealizedCells: [],
  positiveWitnessesExpected: 2,
  positiveWitnessesConfirmed: 2,
  expectedRejectGuards: ['alg_none_baseline_unsigned'],
  coveredRejectGuards: ['alg_none_baseline_unsigned'],
  missingRejectGuards: [],
  guardMismatches: [],
  vacuousRejects: 0,
  knownLive: [],
  staleKnownLivePins: [],
  counterexamples: [],
}
const clean: FuzzerRun = {
  report: fuzz([
    { fixture: SCENARIO, mutator: 'swap403To401', variant: null, rejectedBy: 'x' },
    { fixture: CORPUS, mutator: 'swap403To401', variant: null, rejectedBy: 'x' },
  ]),
  model,
  tierB: null,
  bmc: bmcSuiteReportOf([bmcFamily]),
  dbFrame,
  lifecycle,
  dbCreate,
  property: null,
  scenarioSeeds: [SCENARIO],
  elapsedMs: 1,
  json: false,
}

function settle(run: FuzzerRun): { status: number; stdout: string; stderr: string } {
  let stdout = ''
  let stderr = ''
  const status = settleFuzzerRun(run, {
    stdout: c => (stdout += c),
    stderr: c => (stderr += c),
  })
  return { status, stdout, stderr }
}

describe('clean-twin fuzzer vacuity gates (QA P1 infra-e67052aa92)', () => {
  test('a fully exercised run is OK', () => {
    const r = settle(clean)
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stdout, /OK fixtures=2 applied=2 .* db_frame_realized=70 .* lifecycle_checked=3/)
  })

  test('proof 1: a DB-frame sub-cube that realized nothing is VACUOUS, not OK', () => {
    const none = settle({ ...clean, dbFrame: { ...dbFrame, realized: 0, unrealized: 96 } })
    assert.equal(none.status, 2, none.stdout)
    assert.match(none.stderr, /VACUOUS db-frame check: 2 seed\(s\), 0 realized/)
    const axis = settle({ ...clean, dbFrame: { ...dbFrame, unrealizedValues: ['owner=other'] } })
    assert.equal(axis.status, 2, axis.stdout)
    assert.match(axis.stderr, /VACUOUS db-frame check: .*\[owner=other\]/)
  })

  test('proof 2: a lifecycle lane with 0 checked or one unrealized invariant is VACUOUS, not OK', () => {
    const none = settle({
      ...clean,
      lifecycle: {
        ...lifecycle,
        checked: 0,
        unrealized: 9,
        unrealizedInvariants: ['403_revocation'],
      },
    })
    assert.equal(none.status, 2, none.stdout)
    assert.match(none.stderr, /VACUOUS lifecycle check: 3 seed\(s\), 0 checked/)
    const one = settle({
      ...clean,
      lifecycle: { ...lifecycle, unrealizedInvariants: ['403_revocation'] },
    })
    assert.equal(one.status, 2, one.stdout)
    assert.match(one.stderr, /VACUOUS lifecycle check: .*\[403_revocation\]/)
  })

  test('the seeded property lane: 0 replayed worlds is VACUOUS; a confirming world is a shrunk CLEAN_TWIN_FP', () => {
    const lane = { worlds: 8, seed: 7, workers: 2, applied: 8, vacant: 0, depths: [3, 3, 2] }
    const ok = settle({ ...clean, property: { ...lane, counterexamples: [] } })
    assert.equal(ok.status, 0, ok.stderr)
    assert.match(
      ok.stdout,
      /db_create_realized=85 lifecycle_checked=3 property_worlds=8 elapsedMs=/,
    )
    const vacuous = settle({
      ...clean,
      property: { ...lane, applied: 0, vacant: 8, counterexamples: [] },
    })
    assert.equal(vacuous.status, 2, vacuous.stdout)
    assert.match(vacuous.stderr, /VACUOUS property lane: 8 world\(s\), 0 replayed/)
    const witness = {
      world: 5,
      fixture: CORPUS,
      evaluator: 'evaluateSnapshot',
      chain: ['swap403To401', 'markBodyCut'] as const,
      shrunk: ['markBodyCut'] as const,
    }
    const fp = settle({ ...clean, property: { ...lane, counterexamples: [witness] } })
    assert.equal(fp.status, 1, fp.stdout)
    const line = fp.stderr.split('\n').find(l => l.startsWith('CLEAN_TWIN_FP {"property"'))
    assert.ok(line, fp.stderr)
    assert.deepEqual(JSON.parse(line.slice('CLEAN_TWIN_FP '.length)).property, {
      ...witness,
      seed: 7,
    })
  })

  test('proof 3: corpus seeds never stand in for a twin-cell scenario lane that fuzzed nothing', () => {
    const corpusOnly = fuzz([
      { fixture: CORPUS, mutator: 'swap403To401', variant: null, rejectedBy: 'x' },
    ])
    const r = settle({ ...clean, report: corpusOnly })
    assert.equal(r.status, 2, r.stdout)
    assert.match(
      r.stderr,
      /VACUOUS scenario lane: 1 confirmed twin-cell seed\(s\), 0 applied mutants/,
    )
    const noSeeds = settle({ ...clean, report: corpusOnly, scenarioSeeds: [] })
    assert.equal(noSeeds.status, 2, noSeeds.stdout)
    // `--fast` (scenarioSeeds: null) never runs the twin-cell lane, so corpus seeds alone are its full fuzz.
    assert.equal(settle({ ...clean, report: corpusOnly, scenarioSeeds: null }).status, 0)
  })

  test('proof 4: a DB-create sub-cube with no seed, no realized cell or an unrealized point is VACUOUS', () => {
    for (const [patch, want] of [
      [
        { seeds: 0, realized: 0, unrealized: 0 },
        /VACUOUS db-create check: 0 seed\(s\), 0 realized/,
      ],
      [{ realized: 0, unrealized: 89 }, /VACUOUS db-create check: 1 seed\(s\), 0 realized/],
      [
        { unrealizedPoints: ['dbRowCanaryTo31Hex(drop_first_nibble)'] },
        /VACUOUS db-create check: .*\[dbRowCanaryTo31Hex\(drop_first_nibble\)\]/,
      ],
    ] as const) {
      const r = settle({ ...clean, dbCreate: { ...dbCreate, ...patch } })
      assert.equal(r.status, 2, r.stdout)
      assert.match(r.stderr, want)
    }
    const cell = [
      'dbRowConcurrentDelta(third_tenant_insert)',
      'dbRowSideTableSameKey(owner_side_row)',
    ]
    const fp = settle({
      ...clean,
      dbCreate: { ...dbCreate, counterexamples: [{ seed: CORPUS, cell, confirmed: true }] },
    })
    assert.equal(fp.status, 1, fp.stdout)
    const line = fp.stderr.split('\n').find(l => l.startsWith('CLEAN_TWIN_FP {"dbCreate"'))
    assert.ok(line, fp.stderr)
    assert.deepEqual(JSON.parse(line.slice('CLEAN_TWIN_FP '.length)).dbCreate.cell, cell)
    const skipped = settle({
      ...clean,
      dbCreate: { ...dbCreate, skippedBaselines: [{ seed: 'dbc-seed', rejectedBy: 'r3' }] },
    })
    assert.equal(skipped.status, 0, skipped.stderr)
    assert.match(skipped.stderr, /db-create seed dbc-seed does not confirm \(r3\)/)
  })

  test('proof 5: a BMC run with a gap in any family is VACUOUS, not OK', () => {
    const ok = settle(clean)
    assert.match(
      ok.stdout,
      / bmc_families=1 bmc_checked=5 bmc_unrealized=0 bmc_tp=2 bmc_missing_guards=0 bmc_tp_cells=1 bmc_indeterminate=0 bmc_known_live=0 /,
    )
    const gaps: readonly (readonly [Partial<BmcFamilyReport>, RegExp])[] = [
      [{ checked: 0 }, /VACUOUS bmc check: 0 checked clean twins \[jwt_auth\]/],
      [{ unrealizedCells: ['jwt_auth:{}: x'] }, /VACUOUS bmc check: unrealized cell\(s\)/],
      [{ positiveWitnessesConfirmed: 0 }, /VACUOUS bmc check: 0 of 2 paired positive witness/],
      [
        { missingRejectGuards: ['anon_control_not_auth_denied'] },
        /uncovered reject guard\(s\) \[jwt_auth:anon_control_not_auth_denied\]/,
      ],
      [
        { positiveWitnessesExpected: 0, positiveWitnessesConfirmed: 0 },
        /VACUOUS bmc check: 0 paired positive witnesses declared \[jwt_auth\]/,
      ],
      [{ expectedRejectGuards: [] }, /0 expected reject guards declared \[jwt_auth\]/],
      [
        { enumeratedTpRejected: ['jwt_auth:{}: over_strict'] },
        /enumerated true positive\(s\) rejected \[jwt_auth:\{\}: over_strict\]/,
      ],
      [
        { guardMismatches: ['jwt_auth:{}: a != b'] },
        /rejected by another guard than their facts name \[jwt_auth:\{\}: a != b\]/,
      ],
      [
        { staleKnownLivePins: ['jwt-login-sink'] },
        /STALE known-live pin\(s\) \[jwt_auth:jwt-login-sink\] no longer reproduce/,
      ],
      [{ vacuousRejects: 1 }, /1 clean twin\(s\) rejected before any guard judged them/],
    ]
    for (const [patch, want] of gaps) {
      const r = settle({ ...clean, bmc: bmcSuiteReportOf([{ ...bmcFamily, ...patch }]) })
      assert.equal(r.status, 2, r.stdout)
      assert.match(r.stderr, want)
    }
    // A healthy family never stands in for an idle one, and no family at all is no check.
    const idle: BmcFamilyReport = { ...bmcFamily, family: 'header_redirect_cors', checked: 0 }
    const half = settle({ ...clean, bmc: bmcSuiteReportOf([bmcFamily, idle]) })
    assert.equal(half.status, 2, half.stdout)
    assert.match(half.stderr, /0 checked clean twins \[header_redirect_cors\]/)
    assert.equal(settle({ ...clean, bmc: bmcSuiteReportOf([]) }).status, 2)
  })

  test('skipped DB-frame and lifecycle baselines are reported, never dropped', () => {
    const r = settle({
      ...clean,
      dbFrame: {
        ...dbFrame,
        skippedBaselines: [{ seed: 'db-seed', evaluator: 'snapshot', rejectedBy: 'r1' }],
      },
      lifecycle: { ...lifecycle, skippedBaselines: [{ seed: 'lc-seed', rejectedBy: 'r2' }] },
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /db-frame seed db-seed does not confirm on snapshot \(r1\)/)
    assert.match(r.stderr, /lifecycle seed lc-seed does not confirm \(r2\)/)
  })
})
