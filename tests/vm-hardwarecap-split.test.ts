/** Host sizing inputs: the explicit worker-concurrency env override and the live available-memory probe. */
import assert from 'node:assert/strict'
import { totalmem } from 'node:os'
import { test } from 'node:test'

import { parseEnvPhaseBConcurrencyOverride } from '../src/server/orchestration/assignments/exec-dispatch.ts'
import { readHostAvailMemBytes } from '../src/server/runtime/sandbox/worker-backend-docker.ts'

test('parseEnvPhaseBConcurrencyOverride honors an explicit KOVO_WORKER_CONCURRENCY override', () => {
  assert.equal(parseEnvPhaseBConcurrencyOverride({ KOVO_WORKER_CONCURRENCY: '8' }), 8)
})

test('readHostAvailMemBytes reports available bytes within physical memory', () => {
  const avail = readHostAvailMemBytes()
  assert.ok(avail > 0 && avail <= totalmem(), `available ${avail} of ${totalmem()}`)
})
