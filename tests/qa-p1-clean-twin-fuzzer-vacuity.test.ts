/**
 * QA P1 class flush (`infra-e67052aa92`): a clean-twin fuzzer lane that ran but exercised nothing is VACUOUS (exit 2),
 * never `OK` (exit 0):
 *
 * 1. a Tier-B axiom check with 0 checked edits or an axiom no seed realized;
 * 2. a scoped seed lane (lifecycle, anonymous read, DB row bracket) with no seed to replay a mutant on: it throws, which the
 *    CLI settles as exit 2;
 * 3. a full run whose twin-cell scenario seeds got 0 applied mutants while corpus seeds alone carried `appliedCount`;
 * 4. a bounded-model-checker run in which a family checked or declared nothing, left a cell unrealized, lost a true
 *    positive or a declared reject guard, was rejected before any guard judged it or by another guard than its facts
 *    name, or holds a stale known-live pin. `--allow-sealed-known-live` (base-pinned grading) lifts the stale pin alone.
 *
 * Each case below drives the real exit logic with the minimal report that reproduces the blind spot; the full in-process
 * `main` run in `tests/kernel-clean-twin-fuzzer.test.ts` proves this tree stays OK and non-vacuous on every gated lane.
 * Skipped baselines are reported, never dropped.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { type FuzzerRun, main, settleFuzzerRun } from '../scripts/kernel-clean-twin-fuzzer.mts'
import { jwtAuthBmcFamily } from '../scripts/lib/clean-twin-bmc-family-jwt.mts'
import {
  type AnyBmcFamily,
  type BmcFamilyReport,
  bmcSuiteReportOf,
  type BmcVerdict,
  type KnownLiveBmcPin,
  runBmcFamily,
} from '../scripts/lib/clean-twin-bmc.mts'
import { loadAllCorpusSeeds } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { fuzzScopedSeeds } from '../scripts/lib/clean-twin-fuzz-shards.mts'
import type { FuzzReport } from '../scripts/lib/clean-twin-mutator.mts'
import type { TierBReport } from '../scripts/lib/clean-twin-tierb-axioms.mts'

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
const tierB: TierBReport = {
  seeds: 1,
  anchors: 2,
  checked: 8,
  evaluations: 9,
  perAxiom: {
    A1_wire_loss: 2,
    A2_principal_renaming: 2,
    A3_citation_permutation: 2,
    A4_exact_replay: 2,
  },
  unrealizedAxioms: [],
  skippedBaselines: [],
  recallFlips: [],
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
  tierB,
  bmc: bmcSuiteReportOf([bmcFamily]),
  allowSealedKnownLive: false,
  persisted: { capsules: 1, mutants: 1, uncapturable: [], drift: [], counterexamples: [] },
  noise: null,
  repro: ['--fast'],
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
    assert.match(
      r.stdout,
      /OK fixtures=2 applied=2 .* tierb_checked=8 .* bmc_checked=5 .* elapsedMs=1$/m,
    )
  })

  test('proof 1: a Tier-B check with 0 checked edits or an unrealized axiom is VACUOUS, not OK', () => {
    const none = settle({ ...clean, tierB: { ...tierB, checked: 0 } })
    assert.equal(none.status, 2, none.stdout)
    assert.match(none.stderr, /VACUOUS tier-b check: 1 seed\(s\), 0 checked/)
    const axiom = settle({ ...clean, tierB: { ...tierB, unrealizedAxioms: ['A4_exact_replay'] } })
    assert.equal(axiom.status, 2, axiom.stdout)
    assert.match(axiom.stderr, /VACUOUS tier-b check: .*\[A4_exact_replay\]/)
  })

  test('a run that stored no capsule or no mutant, or whose noise lane realized nothing, is VACUOUS', () => {
    for (const gap of [{ capsules: 0 }, { mutants: 0 }]) {
      const r = settle({ ...clean, persisted: { ...clean.persisted, ...gap } })
      assert.equal(r.status, 2, r.stdout)
      assert.match(r.stderr, /VACUOUS persisted replay/)
    }
    const lane = { cells: [], identityMisses: [], unreadable: [], unjudged: [], idle: ['hum'] }
    const diff = { regressions: [], healed: [], unbaselined: [], lost: [] }
    const r = settle({ ...clean, noise: { lane, diff } })
    assert.equal(r.status, 2, r.stdout)
    assert.match(r.stderr, /VACUOUS noise lane: 0 cell\(s\), idle mutator\(s\) \[hum\]/)
  })

  test('proof 2: a scoped seed lane with nothing to replay throws, naming its lane', () => {
    const corpus = loadAllCorpusSeeds()
    assert.throws(() => fuzzScopedSeeds({ ...corpus, lifecycle: [] }), /VACUOUS lifecycle fuzz/)
    assert.throws(
      () => fuzzScopedSeeds({ ...corpus, anonymousRead: [] }),
      /VACUOUS anonymous-read fuzz/,
    )
  })

  test('proof 2: a lane is retired only once the kernel method that judges it is gone and it has no seed', () => {
    const corpus = loadAllCorpusSeeds()
    const empty = { ...corpus, anonymousRead: [] }
    assert.throws(() => fuzzScopedSeeds(empty), /VACUOUS anonymous-read fuzz/)
    const withoutJudge = {}
    assert.ok(fuzzScopedSeeds(empty, withoutJudge).appliedCount > 0)
    assert.throws(
      () => fuzzScopedSeeds({ ...empty, lifecycle: [] }, withoutJudge),
      /VACUOUS lifecycle/,
    )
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

  test('proof 4: a BMC run with a gap in any family is VACUOUS, not OK', () => {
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

  describe('--allow-sealed-known-live', () => {
    // A finding the real kernel seals, still pinned as live: base's pins as they grade the branch that sealed it.
    const pin: KnownLiveBmcPin = {
      id: 'jwt-login-sink',
      family: 'jwt_auth',
      guard: 'anon_control_not_auth_denied',
      why: 'no 401 / 403 ever refused an anonymous caller',
      summary: 'a login-sink redirect counts as an anonymous denial',
    }
    const family: AnyBmcFamily = { ...jwtAuthBmcFamily, knownLivePins: [pin] }
    /** The pinned family on a kernel whose reject by the pin's guard is replaced by `verdict`. */
    const pinnedGuardGives = (verdict: BmcVerdict): BmcFamilyReport =>
      runBmcFamily(
        {
          ...family,
          evaluate: t => {
            const v = family.evaluate(t)
            return !v.confirmed && v.rejectCode === pin.guard ? verdict : v
          },
        },
        { tier: 'fast' },
      )
    const rejects = (rejectCode: string): BmcVerdict => ({
      confirmed: false,
      family: 'jwt_auth',
      rejectCode,
      detail: '',
    })
    const graded = (report: BmcFamilyReport, allowSealedKnownLive: boolean) =>
      settle({ ...clean, bmc: bmcSuiteReportOf([report]), allowSealedKnownLive })

    test('a cleanly sealed pin exits 2 by default and 0, with a KNOWN_LIVE_SEALED line, under the flag', () => {
      const sealed = runBmcFamily(family, { tier: 'fast' })
      assert.deepEqual([sealed.staleKnownLivePins, sealed.guardMismatches], [[pin.id], []])
      const strict = graded(sealed, false)
      assert.equal(strict.status, 2, strict.stdout)
      assert.match(strict.stderr, /STALE known-live pin\(s\) \[jwt_auth:jwt-login-sink\]/)
      assert.doesNotMatch(strict.stderr, /KNOWN_LIVE_SEALED/)
      const allowed = graded(sealed, true)
      assert.equal(allowed.status, 0, allowed.stderr)
      assert.match(allowed.stderr, /KNOWN_LIVE_SEALED pin\(s\) \[jwt_auth:jwt-login-sink\]/)
      assert.doesNotMatch(settle({ ...clean, allowSealedKnownLive: true }).stderr, /SEALED/)
    })

    test('the flag without the BMC lane (--no-scenarios) is a usage error, never a silent no-op', async () => {
      let stderr = ''
      const status = await main(
        ['--no-scenarios', '--allow-sealed-known-live'],
        { stdout: () => undefined, stderr: c => (stderr += c) },
        { kind: 'absent' },
      )
      assert.equal(status, 2)
      assert.match(stderr, /--allow-sealed-known-live and --no-scenarios are exclusive/)
    })

    test('a pin rejected by another guard, or before any guard, still exits 2', () => {
      for (const [code, want] of [
        ['another_guard', /rejected by another guard than their facts name/],
        ['', /rejected before any guard judged them/],
      ] as const) {
        const report = pinnedGuardGives(rejects(code))
        assert.deepEqual(report.staleKnownLivePins, [pin.id])
        const r = graded(report, true)
        assert.equal(r.status, 2, r.stdout)
        assert.match(r.stderr, want)
        assert.doesNotMatch(r.stderr, /KNOWN_LIVE_SEALED/)
      }
    })

    test('every other gap beside a sealed pin still exits 2, and a confirming clean twin exits 1', () => {
      const sealed: BmcFamilyReport = { ...bmcFamily, staleKnownLivePins: [pin.id] }
      assert.equal(graded(sealed, true).status, 0)
      const gaps: readonly Partial<BmcFamilyReport>[] = [
        { checked: 0 },
        { unrealizedCells: ['jwt_auth:{}: x'] },
        { positiveWitnessesConfirmed: 1 },
        { positiveWitnessesExpected: 0, positiveWitnessesConfirmed: 0 },
        { expectedRejectGuards: [] },
        { enumeratedTpRejected: ['jwt_auth:{}: over_strict'] },
        { guardMismatches: ['jwt_auth:{}: a != b'] },
        { missingRejectGuards: [pin.guard] },
        { vacuousRejects: 1 },
      ]
      for (const gap of gaps)
        assert.equal(graded({ ...sealed, ...gap }, true).status, 2, JSON.stringify(gap))
      // The same family with its pin gone and its guard re-opened: a real, shrunk counterexample.
      const { counterexamples } = runBmcFamily(
        {
          ...jwtAuthBmcFamily,
          evaluate: t => {
            const v = family.evaluate(t)
            return !v.confirmed && v.rejectCode === pin.guard
              ? { confirmed: true, family: 'jwt_auth', proofSummary: 'guard re-opened' }
              : v
          },
        } as AnyBmcFamily,
        { tier: 'fast' },
      )
      assert.ok(counterexamples.length > 0)
      const fp = graded({ ...sealed, counterexamples }, true)
      assert.equal(fp.status, 1, fp.stdout)
      assert.match(fp.stderr, /^CLEAN_TWIN_FP \{"bmc"/m)
    })
  })

  test('skipped fuzz and Tier-B baselines are reported, never dropped', () => {
    const skipped = [{ seed: 'tb-seed', evaluator: 'snapshot', rejectedBy: 'r1' }]
    const r = settle({
      ...clean,
      report: {
        ...clean.report,
        skippedBaselines: [
          { fixture: 'fz-seed', rejectedBy: 'r2', armIdentityInterim: false },
          { fixture: 'fz-interim', rejectedBy: 'r3', armIdentityInterim: true },
        ],
      },
      tierB: { ...tierB, skippedBaselines: skipped },
    })
    assert.equal(r.status, 0, r.stderr)
    assert.match(r.stderr, /tier-b seed tb-seed does not confirm on snapshot \(r1\)/)
    assert.match(r.stderr, /baseline fz-seed does not confirm \(r2\); skipped\n/)
    assert.match(
      r.stderr,
      /baseline fz-interim does not confirm \(r3\); skipped \(arm-identity interim\)/,
    )
  })
})
