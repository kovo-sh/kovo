/**
 * C53-PMR-STEPUP-ELEVATION: login-stage `step_up_bypass` (`effect: 'session_elevation'`) replays the
 * `tests/parity/corpus/c53-stepup-session-elevation-fp.json` `sessionElevationPins` against the real kernel oracle:
 * the confirming login-stage input confirms, and every clean-twin negative control rejects with its pinned code.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateProtocolStateOracle,
  evaluateStepUpFactorBypass,
  type StepUpArm,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'

type ArmKey =
  | 'enrollmentWitness'
  | 'wrongFactorControl'
  | 'wrongFactorReadback'
  | 'unauthControl'
  | 'beforeStateReadback'
  | 'factorlessProbe'
  | 'afterStateReadback'
type LoginArms = Record<ArmKey, StepUpArm | null>
interface Control {
  id: string
  side: 'fp'
  patch: Partial<Record<ArmKey, Partial<StepUpArm> | null>>
  extraTranscript?: StepUpArm[]
  expected: { confirmed: false; rejectedBy: string }
}
interface Pins {
  confirming: LoginArms & { effect: 'session_elevation'; statePath: string[] }
  clean_twin_negative_control: Control[]
}

const corpus = JSON.parse(
  readFileSync(
    new URL('./parity/corpus/c53-stepup-session-elevation-fp.json', import.meta.url),
    'utf8',
  ),
) as { id: string; side: string; expected: { confirmed: boolean }; sessionElevationPins: Pins }
const pins = corpus.sessionElevationPins
const ARM_KEYS: readonly ArmKey[] = [
  'enrollmentWitness',
  'wrongFactorControl',
  'wrongFactorReadback',
  'unauthControl',
  'beforeStateReadback',
  'factorlessProbe',
  'afterStateReadback',
]

/** Applies a per-arm shallow patch (`null` drops the arm); the transcript is every present arm plus extras. */
function loginInput(
  patch: Control['patch'] = {},
  extra: readonly StepUpArm[] = [],
): StepUpFactorBypassInput {
  const { confirming: base } = pins
  const arms = Object.fromEntries(
    ARM_KEYS.map(k => {
      const p = patch[k]
      return [k, p === null ? null : p === undefined ? base[k] : { ...base[k]!, ...p }]
    }),
  ) as LoginArms
  const transcript = [...ARM_KEYS.flatMap(k => arms[k] ?? []), ...extra].sort(
    (a, b) => a.seq - b.seq,
  )
  return { effect: 'session_elevation', statePath: base.statePath, ...arms, transcript }
}

describe('C53-PMR-STEPUP-ELEVATION login-stage step-up bypass (@kernel)', () => {
  it('corpus case is a rejecting FP pin with a confirming twin and distinct controls', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    const ids = pins.clean_twin_negative_control.map(c => c.id)
    assert.ok(ids.length >= 10)
    assert.equal(new Set(ids).size, ids.length)
  })

  it('confirms a factor-less login that elevates the factor-enrolled principal', () => {
    const verdict = evaluateStepUpFactorBypass(loginInput())
    assert.equal(verdict.confirmed, true, JSON.stringify(verdict))
    assert.equal(verdict.rejectedBy, null)
    assert.equal(verdict.evidence.effect, 'session_elevation')
    assert.equal(verdict.evidence.enrollment, 'enrollment')
    const routed = evaluateProtocolStateOracle({ oracle: 'step_up_bypass', input: loginInput() })
    assert.equal(routed.confirmed, true)
  })

  for (const control of pins.clean_twin_negative_control) {
    it(`rejects clean twin ${control.id}`, () => {
      const verdict = evaluateStepUpFactorBypass(
        loginInput(control.patch, control.extraTranscript ?? []),
      )
      assert.equal(verdict.confirmed, false)
      assert.equal(verdict.rejectedBy, control.expected.rejectedBy, verdict.reason)
    })
  }

  it('rejects a missing or malformed wrong-factor readback', () => {
    const missing = evaluateStepUpFactorBypass(loginInput({ wrongFactorReadback: null }))
    assert.equal(missing.rejectedBy, 'step_up_bypass_missing_arm')
    const reused = evaluateStepUpFactorBypass(
      loginInput({ wrongFactorReadback: { exchangeId: 'before' } }),
    )
    assert.equal(reused.rejectedBy, 'step_up_bypass_arm_reuse')
  })

  it('the login-stage input never confirms under an in-session effect', () => {
    for (const effect of [
      'factor_removal',
      'resource_deletion',
      'secret_rotation',
      'identity_rebind',
    ] as const) {
      const verdict = evaluateStepUpFactorBypass({ ...loginInput(), effect })
      assert.equal(verdict.confirmed, false, effect)
      assert.equal(verdict.rejectedBy, 'step_up_bypass_session_custody', effect)
    }
  })
})
