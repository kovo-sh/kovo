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
      const verdict = evaluateStepUpFactorBypass({
        ...loginInput(),
        effect,
        guardedFactorless: null,
      })
      assert.equal(verdict.confirmed, false, effect)
      assert.equal(verdict.rejectedBy, 'step_up_bypass_session_custody', effect)
    }
  })
})

interface ReplayPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly expectedRejectedBy?: string
  readonly input: StepUpFactorBypassInput
}
const replayPins = (id: string): readonly ReplayPin[] =>
  (
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as {
      c21Pins: ReplayPin[]
    }
  ).c21Pins

/** R3-05: a signed-in read before the factor-less login may have approved it, though its method is safe. */
describe('R3-05 session_elevation competing read approvals (@kernel)', () => {
  const pinned = [
    ...replayPins('r305-session-elevation-get-approval-and-flat-status-fp'),
    ...replayPins('r305-session-elevation-post-readback-set-cookie-fp'),
    ...replayPins('r305-session-elevation-protected-record-tp'),
  ]
  for (const pin of pinned)
    it(`${pin.side === 'tp' ? 'confirms' : 'rejects'} ${pin.id}`, () => {
      const v = evaluateStepUpFactorBypass(pin.input)
      assert.equal(v.confirmed, pin.side === 'tp', JSON.stringify(v))
      assert.equal(v.rejectedBy, pin.side === 'tp' ? null : pin.expectedRejectedBy)
    })

  const served = pinned.find(p => p.id === 'protected-record-plain-profile-read-before-probe')!
  const withRead = (patch: Partial<StepUpArm>): StepUpFactorBypassInput => ({
    ...served.input,
    transcript: served.input.transcript.map(x =>
      x?.exchangeId === 'profile' ? { ...x, ...patch } : x,
    ),
  })
  const approvals: readonly (readonly [string, Partial<StepUpArm>])[] = [
    ['carries a body', { requestBody: '{"approve":true}' }],
    ['has unrecorded response headers', { responseHeaders: undefined }],
    ['has a cut Set-Cookie line', { responseSetCookieHeaderTruncated: true }],
  ]
  for (const [name, patch] of approvals)
    it(`rejects when the earlier signed-in read ${name}`, () => {
      const v = evaluateStepUpFactorBypass(withRead(patch))
      assert.equal(v.rejectedBy, 'step_up_bypass_readback_session_custody', JSON.stringify(v))
    })

  it('confirms when an earlier repeat of the GET readback rolls its session cookie', () => {
    // The cited enrollment read is this same request, so the repeat adds no way to approve the login.
    const base = pinned.find(p => p.id === 'protected-record-repeated-readback-before-probe')!.input
    const arms = new Set(ARM_KEYS.map(k => base[k as keyof typeof base] as StepUpArm | null))
    const armIds = new Set([...arms].map(a => a?.exchangeId))
    const rolled = { 'content-type': 'application/json', 'set-cookie': 'sid=rolled; HttpOnly' }
    const repeats = base.transcript.filter(x => !armIds.has(x!.exchangeId))
    assert.equal(repeats.length, 1)
    const transcript = base.transcript.map(x =>
      x === repeats[0] ? { ...x!, responseHeaders: rolled } : x,
    )
    const v = evaluateStepUpFactorBypass({ ...base, transcript })
    assert.equal(v.confirmed, true, JSON.stringify(v))
  })

  const repeatedPost = pinned.find(p => p.id === 'post-readback-repeat-sets-cookie-before-probe')!
  const mutation = JSON.stringify({ query: 'mutation Approve { approveLogin { id } }' })
  const mintingPosts: readonly (readonly [string, Partial<StepUpArm>])[] = [
    ['is a GraphQL mutation', { requestBody: mutation }],
    ['was redirected', { status: 302, responseHeaders: { location: '/home' } }],
    ['carried no session', { principalId: null, credentialFingerprint: null }],
  ]
  for (const [name, patch] of mintingPosts)
    it(`rejects when the earlier POST beside a GraphQL readback ${name}`, () => {
      const transcript = repeatedPost.input.transcript.map(x =>
        x?.exchangeId === 'repeat' ? { ...x, ...patch } : x,
      )
      const v = evaluateStepUpFactorBypass({ ...repeatedPost.input, transcript })
      assert.equal(v.rejectedBy, 'step_up_bypass_readback_session_custody', JSON.stringify(v))
    })
})
