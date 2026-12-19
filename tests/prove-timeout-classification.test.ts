import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  isProveTimeoutError,
  ProveSandboxTimeoutError,
} from '../src/server/verify/coding-prove/prove-round-lifecycle.ts'
import { ProveHttpTransportError } from '../src/server/verify/coding-prove/prove-transport-error.ts'

test('a target timeout is a transport error, never the sandbox round timeout', () => {
  const target = new ProveHttpTransportError(
    'upstream request timed out after 10000ms',
    'ETIMEDOUT',
  )
  assert.equal(isProveTimeoutError(target), false)
  assert.equal(isProveTimeoutError(new ProveSandboxTimeoutError('round 1 exceeded 30ms')), true)
  assert.equal(isProveTimeoutError({ code: 'ERR_SCRIPT_EXECUTION_TIMEOUT' }), true)
  // Typed signals only: timeout-worded message text without the vm code never classifies.
  assert.equal(isProveTimeoutError(new Error('Script execution timed out after 5ms')), false)
})
