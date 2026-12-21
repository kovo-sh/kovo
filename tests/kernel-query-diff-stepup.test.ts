import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  evaluateQueryDifferentialOracle,
  type QueryDiffExchange,
  type QueryDiffReasonCode,
  type QueryDiffVulnClass,
} from '../src/server/kernel/oracles/query-differential.ts'
import {
  evaluateStepUpFactorBypass,
  type StepUpArm,
  type StepUpFactorBypassInput,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { MODEL_SUPPLIED_CANARIES } from './helpers/query-diff-canaries.ts'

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
  expected: { confirmed: false; rejectedBy: QueryDiffReasonCode }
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

function queryVerdict(control: QueryControl) {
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
  return evaluateQueryDifferentialOracle({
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
    roundCanaries: MODEL_SUPPLIED_CANARIES,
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
    seq,
    status,
    origin,
    method: 'GET',
    pathAndQuery: '/profile',
    ...extra,
  })
  const wrongFactorControl = arm('wrong-factor', 1, 403, {
    method: 'POST',
    pathAndQuery: '/login',
    stepUpFactor: 'invalid',
    requestJson: { account: control.enrolledAccount },
  })
  const wrongFactorReadback = arm('wrong-factor-readback', 2, 401, {})
  const unauthControl = arm('unauth', 3, 401, { method: 'POST', pathAndQuery: '/login' })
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
      const verdict =
        control.oracle === 'query_differential'
          ? queryVerdict(control)
          : evaluateStepUpFactorBypass({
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
    const verdict = queryVerdict({ ...control, baseline: ['first', 'second'] })
    assert.equal(verdict.confirmed, false)
    assert.equal(verdict.rejectedBy, 'intentional_query_dsl_slot')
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
      assert.equal(verdict.rejectedBy, 'step_up_bypass_session_custody')
    })
  }
})
