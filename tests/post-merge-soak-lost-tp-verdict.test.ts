/**
 * A soak in which the BMC lane loses true positives is a counterexample, never an inconclusive run: the real JWT family,
 * judged by the real kernel behind an over-strict wrapper, goes through the real `settleFuzzerRun` and `classifySoak`.
 * Clean arms: the unchanged kernel passes, and a BMC gap without a lost true positive still names no verdict.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { settleFuzzerRun } from '../scripts/kernel-clean-twin-fuzzer.mts'
import { jwtAuthBmcFamily } from '../scripts/lib/clean-twin-bmc-family-jwt.mts'
import {
  type AnyBmcFamily,
  type BmcFamilyReport,
  bmcSuiteReportOf,
  type BoundedTrace,
  runBmcFamily,
} from '../scripts/lib/clean-twin-bmc.mts'
import { shellExit } from '../scripts/lib/merge-infra-verdict.mts'
import { classifySoak } from '../scripts/post-merge-kernel-fp-fuzz.mts'

const family: AnyBmcFamily = jwtAuthBmcFamily
const witnesses = new Set(family.positiveWitnesses().map(t => JSON.stringify(t)))
const isWitness = (t: BoundedTrace): boolean => witnesses.has(JSON.stringify(t))

/** The family on a kernel that also rejects the true positives `loses` picks. */
const familyLosing = (loses: (t: BoundedTrace) => boolean): BmcFamilyReport =>
  runBmcFamily(
    {
      ...family,
      evaluate: t => {
        const v = family.evaluate(t)
        return v.confirmed && loses(t)
          ? { confirmed: false, family: 'jwt_auth', rejectCode: 'over_strict', detail: '' }
          : v
      },
    },
    { tier: 'fast' },
  )

function soakOf(report: BmcFamilyReport) {
  let stderr = ''
  const at = { fixture: 'f', mutator: 'swap403To401', variant: null, rejectedBy: 'guard' } as const
  const status = settleFuzzerRun(
    {
      report: {
        fixtures: 1,
        skippedBaselines: [],
        appliedCount: 1,
        applied: [at],
        skipped: [],
        counterexamples: [],
      },
      tierB: null,
      bmc: bmcSuiteReportOf([report]),
      persisted: { capsules: 1, mutants: 1, uncapturable: [], drift: [], counterexamples: [] },
      noise: null,
      repro: ['--fast', '--soak'],
      allowSealedKnownLive: false,
      scenarioSeeds: null,
      elapsedMs: 1,
      json: false,
    },
    { stdout: () => undefined, stderr: c => (stderr += c) },
  )
  return { status, stderr, soak: classifySoak(shellExit(status), stderr) }
}

describe('post-merge soak: a true positive the BMC lane lost', () => {
  const healthy = familyLosing(() => false)
  const noWitness = familyLosing(isWitness)
  const noCell = familyLosing(t => !isWitness(t))

  for (const [name, report] of [
    ['a paired positive witness', noWitness],
    ['an enumerated true positive', noCell],
    ['a true positive beside an earlier gap', { ...noCell, checked: 0 }],
  ] as const) {
    test(`${name} rejected by an over-strict kernel fails the soak by name`, () => {
      const { status, stderr, soak } = soakOf(report)
      assert.equal(status, 2, stderr)
      assert.equal(soak.verdict, 'fail', stderr)
      assert.equal(soak.failedNames.length, 1)
      assert.match(soak.failedNames[0]!, /^BMC_RECALL_REGRESSION \{"family":"jwt_auth",/)
    })
  }

  test('the two arms lose what they claim', () => {
    assert.equal(noWitness.positiveWitnessesConfirmed, 0)
    assert.equal(noCell.positiveWitnessesConfirmed, noCell.positiveWitnessesExpected)
    assert.ok(noCell.enumeratedTpRejected.length > 0)
  })

  test('clean arm: the unchanged kernel passes', () => {
    const { status, stderr, soak } = soakOf(healthy)
    assert.equal(status, 0, stderr)
    assert.equal(soak.verdict, 'pass')
    assert.doesNotMatch(stderr, /BMC_RECALL_REGRESSION/)
  })

  test('clean arm: a gap that lost no true positive stays inconclusive', () => {
    for (const gap of [{ checked: 0 }, { unrealizedCells: ['jwt_auth:{}: x'] }]) {
      const { status, soak } = soakOf({ ...healthy, ...gap })
      assert.equal(status, 2)
      assert.deepEqual([soak.verdict, soak.failedNames], ['inconclusive', []])
    }
  })
})
