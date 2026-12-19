/**
 * Rung-1 (< 5s, `$0`) pin: the retired one-cell replay narrowing (`matrixCell`) is never written again, and a stored
 * artifact still carrying the key is read fail-closed: absent / `null` replays the whole confirmed script, a stored cell
 * names a narrowing no round can reproduce, so it is refused (a retest never widens to a full fan-out).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildPersistedProveArtifact,
  ProveArtifactValidationError,
  validatePersistedProveArtifact,
} from '../src/server/verify/coding-prove/prove-artifact.ts'

const artifact = buildPersistedProveArtifact({
  proof: {
    oracle: 'tenancy_canary',
    mode: 'read',
    script: "await kovo.diff({ probe: () => kovo.http('bob', { url: '/api/items/1' }) })",
  },
  targetOrigin: 'https://app.test',
  personas: [
    { id: 'bob', tenant: 'tenant-b', role: 'member', authenticated: true, routingHeaders: {} },
  ],
  createdAt: 1,
})

test('a new artifact never carries matrixCell', () => {
  assert.equal('matrixCell' in artifact, false)
})

test('a stored artifact with matrixCell null still validates and drops the key', () => {
  const read = validatePersistedProveArtifact({ ...artifact, matrixCell: null })
  assert.equal('matrixCell' in read, false)
  assert.equal(read.scriptSha256, artifact.scriptSha256)
})

test('a stored one-cell narrowing fails closed (never replayed as the full script)', () => {
  assert.throws(
    () =>
      validatePersistedProveArtifact({
        ...artifact,
        matrixCell: { persona: 'bob', rowId: 'id=1' },
      }),
    (err: unknown) =>
      err instanceof ProveArtifactValidationError &&
      err.reasonCode === 'prove_artifact_field_invalid',
  )
})
