/**
 * The operator "Cancel step" control and the server `cancel_step` command share one
 * cancelability predicate (`isCancelableStepStatus`) and one run-finished predicate
 * (`isRunFinished`), so the UI never offers a cancel the server would silently no-op.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { isRunFinished, toCanonicalRunStatus } from '../src/shared/run-status.ts'
import {
  chainStepStatuses,
  isCancelableStepStatus,
  isRetryableStepStatus,
  isTerminalStepStatus,
} from '../src/step-status.ts'

describe('isCancelableStepStatus', () => {
  test('matches non-terminal or retry-eligible terminal for every ChainStepStatus', () => {
    for (const status of chainStepStatuses) {
      assert.equal(
        isCancelableStepStatus(status),
        !isTerminalStepStatus(status) || isRetryableStepStatus(status),
        status,
      )
    }
  })

  test('settled blocked steps are not cancelable; retryable terminals are', () => {
    assert.equal(isCancelableStepStatus('blocked'), false)
    assert.equal(isCancelableStepStatus('complete'), false)
    assert.equal(isCancelableStepStatus('canceled'), false)
    assert.equal(isCancelableStepStatus('turn_capped'), true)
    assert.equal(isCancelableStepStatus('nudged_out'), true)
    assert.equal(isCancelableStepStatus('pending'), true)
    assert.equal(isCancelableStepStatus('running'), true)
  })

  test('fails closed on unknown or missing statuses', () => {
    for (const bogus of [null, undefined, '', 'unknown_status']) {
      assert.equal(isCancelableStepStatus(bogus), false, String(bogus))
    }
  })
})

describe('isRunFinished', () => {
  test('terminal status, legacy alias, or completed phase finishes a run', () => {
    assert.equal(isRunFinished({ status: 'complete' }), true)
    assert.equal(isRunFinished({ status: 'cancelled' }), true)
    assert.equal(isRunFinished({ status: 'running', phase: 'complete' }), true)
    assert.equal(isRunFinished({ status: 'running', phase: 'investigation' }), false)
    assert.equal(isRunFinished({ status: 'paused' }), false)
  })

  test('derived activity lifecycle takes precedence over the raw status', () => {
    assert.equal(isRunFinished({ status: 'running' }, { lifecycle: 'stopped' }), true)
    assert.equal(isRunFinished({ status: 'completed' }, { lifecycle: 'running' }), false)
    assert.equal(isRunFinished({ status: 'failed' }, null), true)
  })
})

describe('toCanonicalRunStatus', () => {
  test('folds legacy aliases and fails closed to stopped', () => {
    assert.equal(toCanonicalRunStatus(' Completed '), 'complete')
    assert.equal(toCanonicalRunStatus('canceled'), 'stopped')
    assert.equal(toCanonicalRunStatus('queued'), 'waiting')
    assert.equal(toCanonicalRunStatus('budget_paused'), 'budget_paused')
    assert.equal(toCanonicalRunStatus(null), 'stopped')
    assert.equal(toCanonicalRunStatus('nonsense'), 'stopped')
  })
})
