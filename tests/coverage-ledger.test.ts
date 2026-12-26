/**
 * C39 clean-twin settlement: real `CodingProveHost` kernel rejections classify as terminal `enforced_control` /
 * `not_applicable`, and script or transport defects never do.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import {
  classifyProveOutcome,
  type ProveOutcomeEvidence,
} from '../src/server/core/coverage/prove-outcome-classifier.ts'

/** Shape of a `CodingProveHost` kernel rejection: `failedStage` and `reasonCode` both carry `rejectedBy`. */
const kernelReject = (code: string): ProveOutcomeEvidence => ({
  confirmed: false,
  failedStage: code,
  reasonCode: code,
})

describe('prove outcome classifier: CodingProveHost kernel rejections', () => {
  test('decisive-probe denials after a passed control stage settle enforced_control', () => {
    for (const code of [
      'probe_not_ok_or_empty_data',
      'probe_not_ok',
      'probe_not_2xx',
      'probe_empty_data',
      'capability_unlock_after_not_ok',
      'cross_tenant_denial_not_role_premise',
      'control_denied_or_enforced',
      'enforced_control',
    ]) {
      assert.equal(classifyProveOutcome(kernelReject(code)), 'enforced_control', code)
    }
  })

  test('structural inapplicability settles not_applicable', () => {
    for (const code of ['actor_role_not_below_required', 'not_applicable']) {
      assert.equal(classifyProveOutcome(kernelReject(code)), 'not_applicable', code)
    }
    // A role-premise miss with no attached premise facts checked nothing: it settles nothing.
    assert.equal(classifyProveOutcome(kernelReject('missing_role_restriction_premise')), 'open')
  })

  test('script defects, sandbox misuse, transport errors, and choreography omissions stay non-terminal', () => {
    const misuse = {
      confirmed: false,
      failedStage: 'sandbox_api_misuse',
      reasonCode: 'sandbox_api_misuse',
      errorClass: 'script_error',
    } as const
    assert.equal(classifyProveOutcome(misuse), 'open')
    assert.equal(
      classifyProveOutcome({
        confirmed: false,
        failedStage: 'script_error',
        reasonCode: 'script_error',
        errorClass: 'script_error',
      }),
      'open',
    )
    assert.equal(
      classifyProveOutcome({
        confirmed: false,
        failedStage: 'http_error',
        reasonCode: 'http_error',
        errorClass: 'http_error',
      }),
      'transient_error',
    )
    // A script error beside an enforcement code is still the worker's own defect.
    assert.equal(
      classifyProveOutcome({
        confirmed: false,
        reasonCode: 'probe_not_ok_or_empty_data',
        errorClass: 'script_error',
      }),
      'open',
    )
    for (const code of [
      'missing_host_victim_canary',
      'missing_cross_tenant_probe',
      'unhandled_script_rejection',
      'victim_anchor_unverified',
      'tenancy_canary_rejected',
    ]) {
      assert.equal(classifyProveOutcome(kernelReject(code)), 'open', code)
    }
  })
})
