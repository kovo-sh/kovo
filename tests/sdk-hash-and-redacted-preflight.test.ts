/**
 * Host redaction sentinel: `REDACTION_SENTINEL_RE` recognizes host redaction placeholders, never bare words
 * (the retired worker SDK halves of this suite were deleted with `worker/kovo_verify`).
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { REDACTION_SENTINEL_RE } from '../src/server/boundary/custody/derived.ts'

test('REDACTION_SENTINEL_RE matches host redaction placeholders, never bare words', () => {
  assert.equal(REDACTION_SENTINEL_RE.test('[redacted:cap:hop_1:x]'), true)
  assert.equal(REDACTION_SENTINEL_RE.test('[redacted]'), true)
  assert.equal(REDACTION_SENTINEL_RE.test('[pii:redacted]'), true)
  assert.equal(REDACTION_SENTINEL_RE.test('redacted'), false)
})
