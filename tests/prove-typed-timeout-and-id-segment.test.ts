/**
 * Contract: the coding-prove host classifies a sandbox timeout ONLY from typed signals (never message text).
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  isProveTimeoutError,
  ProveSandboxTimeoutError,
} from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { ProveHttpTransportError } from '../src/server/verify/coding-prove/prove-transport-error.ts'

describe('typed sandbox-timeout classification', () => {
  it('the host timeout error and the node:vm timeout code classify as sandbox_timeout', () => {
    assert.equal(isProveTimeoutError(new ProveSandboxTimeoutError('round 1 deadline')), true)
    const vmTimeout = Object.assign(new Error('Script execution timed out after 50ms'), {
      code: 'ERR_SCRIPT_EXECUTION_TIMEOUT',
    })
    assert.equal(isProveTimeoutError(vmTimeout), true)
  })

  it('timeout-worded messages without a typed signal are not sandbox timeouts', () => {
    assert.equal(isProveTimeoutError(new Error('upstream timed out')), false)
    const regexFailed = Object.assign(
      new Error('match_regex_failed: pattern evaluation timed out'),
      {
        code: 'match_regex_failed',
      },
    )
    assert.equal(isProveTimeoutError(regexFailed), false)
    assert.equal(isProveTimeoutError({ message: 'timed out' }), false)
    assert.equal(isProveTimeoutError('timed out'), false)
    assert.equal(isProveTimeoutError(null), false)
  })

  it('a brokered-send transport failure is never a sandbox timeout', () => {
    const transport = Object.assign(new ProveHttpTransportError('request timed out', 'timeout'), {
      code: 'ERR_SCRIPT_EXECUTION_TIMEOUT',
    })
    assert.equal(isProveTimeoutError(transport), false)
  })
})
