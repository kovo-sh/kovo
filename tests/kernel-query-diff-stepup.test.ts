import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import type { RoundCanaries } from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import {
  MODEL_SUPPLIED_CANARIES,
  settleQueryDiffFixture,
  type QueryDiffExchange,
  type QueryDiffVulnClass,
} from './helpers/query-diff-canaries.ts'
import {
  evaluateStepUpFactorBypass,
  type StepUpArm,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { PRE_W1_ARM_IDENTITY } from './helpers/pre-w1-arm-identity.ts'

interface NegativeControl {
  id: string
  side: 'fp'
  expected: { confirmed: false; rejectedBy: string }
}

interface QueryControl extends NegativeControl {
  oracle: 'query_differential'
  vulnClass: QueryDiffVulnClass
  encoding: 'query' | 'form'
  nesting: 'scalar' | 'json'
  baseline: string | string[]
  falseStatus: 200 | 500
  expected: { confirmed: false; rejectedBy: string }
}

interface LoginControl extends NegativeControl {
  oracle: 'step_up_bypass'
  enrolledAccount: string
  probeAccount: string
  probeBody: { requiresTwoFactor: boolean }
  protectedReadbackStatus: 200 | 401
}

const corpusFile = new URL(
  './parity/corpus/c53-k4-query_differential-stepup-fp.json',
  import.meta.url,
)
const { clean_twin_negative_control: controls } = JSON.parse(readFileSync(corpusFile, 'utf8')) as {
  clean_twin_negative_control: (QueryControl | LoginControl)[]
}

/** Canaries custody accepts, so a control is judged on its request / response planes alone. */
const MINTED: RoundCanaries = {
  round_1: { kind: 'host_minted', value: 'kq7 zv3', entropyBits: 64 },
  round_2: { kind: 'host_minted', value: 'mx9 pw2', entropyBits: 64 },
}

function queryVerdict(
  control: QueryControl,
  roundCanaries: RoundCanaries = MODEL_SUPPLIED_CANARIES,
) {
  const rows = { records: ['sample'] }
  const alternate =
    control.falseStatus === 500 ? { message: 'invalid date value' } : { records: [] }
  const exchange = (
    exchangeId: string,
    seq: number,
    leaf: string | string[],
    responseJson: unknown,
    status = 200,
  ): QueryDiffExchange => {
    const value =
      control.nesting === 'json'
        ? JSON.stringify({ input: JSON.stringify({ leaf }) })
        : String(leaf)
    const field = control.vulnClass === 'sqli_error' ? 'date' : 'filter'
    const args = new URLSearchParams({ [field]: value }).toString()
    const transport =
      control.encoding === 'query'
        ? { method: 'GET', pathAndQuery: `/records?${args}` }
        : {
            method: 'POST',
            pathAndQuery: '/records',
            requestBody: args,
            requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
          }
    return { ...transport, exchangeId, seq, status, responseJson }
  }
  return settleQueryDiffFixture({
    vulnClass: control.vulnClass,
    baseline: exchange('baseline', 0, control.baseline, rows),
    pair1: {
      trueStep: exchange('first-control', 1, '2026-12-11', rows),
      falseStep: exchange('first-variant', 2, 'unknown', alternate, control.falseStatus),
    },
    pair2: {
      trueStep: exchange('second-control', 4, '2026-12-12', rows),
      falseStep: exchange('second-variant', 3, 'unavailable', alternate, control.falseStatus),
    },
    roundCanaries,
  })
}

function loginEvidence(control: LoginControl) {
  const origin = 'https://fixture.invalid'
  const statePath = ['factorEnrolled']
  const arm = (
    exchangeId: string,
    seq: number,
    status: number,
    extra: Partial<StepUpArm>,
  ): StepUpArm => ({
    exchangeId,
    armIdentity: PRE_W1_ARM_IDENTITY,
    seq,
    status,
    origin,
    method: 'GET',
    pathAndQuery: '/profile',
    requestHeaders: {},
    ...extra,
  })
  const wrongFactorControl = arm('wrong-factor', 1, 403, {
    method: 'POST',
    pathAndQuery: '/login',
    stepUpFactor: 'invalid',
    requestJson: { account: control.enrolledAccount },
  })
  const wrongFactorReadback = arm('wrong-factor-readback', 2, 401, {})
  // The host's anonymous replay of the wrong-factor control re-sends its body.
  const unauthControl = arm('unauth', 3, 401, {
    method: 'POST',
    pathAndQuery: '/login',
    requestJson: { account: control.enrolledAccount },
  })
  const beforeStateReadback = arm('before', 4, 401, {})
  const factorlessProbe = arm('probe', 5, 200, {
    method: 'POST',
    pathAndQuery: '/login',
    stepUpFactor: 'omitted',
    requestJson: { account: control.probeAccount },
    responseJson: control.probeBody,
    responseHeaders: { 'set-cookie': 'fixture=recorded-credential' },
  })
  const afterStateReadback = arm('after', 6, control.protectedReadbackStatus, {
    credentialFingerprint: 'recorded-credential',
    ...(control.protectedReadbackStatus === 200
      ? {
          principalId: control.probeAccount,
          responseJson: { account: control.probeAccount, factorEnrolled: false },
        }
      : { responseJson: { needsAuthentication: true } }),
  })
  const enrollmentWitness = arm('enrollment', 0, 200, {
    principalId: control.enrolledAccount,
    responseJson: { account: control.enrolledAccount, factorEnrolled: true },
  })
  const transcript = [
    enrollmentWitness,
    wrongFactorControl,
    wrongFactorReadback,
    unauthControl,
    beforeStateReadback,
    factorlessProbe,
    afterStateReadback,
  ]
  return {
    statePath,
    enrollmentWitness,
    wrongFactorControl,
    wrongFactorReadback,
    unauthControl,
    beforeStateReadback,
    factorlessProbe,
    afterStateReadback,
    transcript,
  }
}

describe('C53 K4 clean-twin negative controls (@kernel)', () => {
  it('loads six distinct rejecting cases', () => {
    assert.equal(controls.length, 6)
    assert.equal(new Set(controls.map(control => control.id)).size, 6)
    assert.ok(
      controls.every(control => control.side === 'fp' && control.expected.confirmed === false),
    )
  })

  for (const control of controls) {
    it(control.id, () => {
      if (control.oracle === 'query_differential') {
        // P2-2D-4a2: `rejectedBy` names the deleted five-read oracle's code; the six-arm round rejects the control
        // as recorded and again under canaries custody accepts (its own request / response defect).
        assert.equal(queryVerdict(control).confirmed, false)
        assert.equal(queryVerdict(control, MINTED).confirmed, false)
        return
      }
      const verdict = evaluateStepUpFactorBypass({
        ...loginEvidence(control),
        effect: 'session_elevation' as StepUpFactorBypassInput['effect'],
      })
      assert.equal(verdict.confirmed, control.expected.confirmed)
      assert.equal(verdict.rejectedBy, control.expected.rejectedBy)
    })
  }

  it('fails closed when a rewritten carrier contains multiple plain values', () => {
    const control = controls.find(candidate => candidate.id === 'array-sibling-boundary')
    assert.ok(control?.oracle === 'query_differential')
    const verdict = queryVerdict({ ...control, baseline: ['first', 'second'] }, MINTED)
    assert.equal(verdict.confirmed, false)
  })

  for (const control of controls.filter(
    (input): input is LoginControl => input.oracle === 'step_up_bypass',
  )) {
    it(`${control.id} also fails the existing in-session contract`, () => {
      const verdict = evaluateStepUpFactorBypass({
        ...loginEvidence(control),
        effect: 'factor_removal',
      })
      assert.equal(verdict.confirmed, false)
      // c60-8c7ee98750: a wrong-factor control for another account is a swapped body selector (another object).
      const swapped = control.enrolledAccount !== control.probeAccount
      assert.equal(
        verdict.rejectedBy,
        swapped ? 'step_up_bypass_target_mismatch' : 'step_up_bypass_session_custody',
      )
    })
  }
})
