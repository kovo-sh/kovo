import assert from 'node:assert/strict'
import { test } from 'node:test'
import { REPO_STAGE_BYTES_ENV_CEILING_BYTES } from '../src/server/run-safety-budgets.ts'
import {
  DEFAULT_MAX_STAGE_BYTES,
  resolveStageLimits,
} from '../src/server/runtime/sandbox/worker-backend-helpers.ts'

test('stage byte limit: default stays 1 GiB when the env override is unset', () => {
  assert.equal(DEFAULT_MAX_STAGE_BYTES, 1024 ** 3)
  assert.equal(resolveStageLimits({ env: {} }).maxBytes, 1024 ** 3)
})

test('stage byte limit: a 2 GiB env override is honored verbatim', () => {
  const env = { KOVO_MAX_STAGE_REPO_BYTES: '2147483648' }
  assert.equal(resolveStageLimits({ env }).maxBytes, 2 * 1024 ** 3)
})

test('stage byte limit: env overrides above 8 GiB clamp to the registered physical ceiling', () => {
  assert.equal(REPO_STAGE_BYTES_ENV_CEILING_BYTES, 8 * 1024 ** 3)
  const env = { KOVO_MAX_STAGE_REPO_BYTES: String(64 * 1024 ** 3) }
  assert.equal(resolveStageLimits({ env }).maxBytes, REPO_STAGE_BYTES_ENV_CEILING_BYTES)
  const atCeiling = { KOVO_MAX_STAGE_REPO_BYTES: String(8 * 1024 ** 3) }
  assert.equal(resolveStageLimits({ env: atCeiling }).maxBytes, REPO_STAGE_BYTES_ENV_CEILING_BYTES)
})
