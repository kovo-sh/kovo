/**
 * pmr-e60db1bd5f13: the OOB promotion path that read K4 custody boundaries is retired, so the run-scoped
 * `oobCustodySink` -> `ExecVerifier.attestOobCustody` chain (and its carrier/boundary maps) had no production reader.
 * Pin that the write-only seam stays deleted: no verifier members, no seam counter, no run-graph slot.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'

import { isSeamCounter } from '../src/server/core/ports/run-graph.ts'
import { ExecVerifier } from '../src/server/verify/inline/exec-verify.ts'

test('ExecVerifier keeps no write-only OOB custody/carrier state', () => {
  const proto = ExecVerifier.prototype as unknown as Record<string, unknown>
  for (const member of [
    'attestOobCustody',
    'getOobCustodyBoundary',
    'recordOobCarrier',
    'getOobCarrier',
    'clearOobCarriers',
  ]) {
    assert.equal(member in proto, false, `${member} must stay retired`)
  }
})

test('the unbound OOB custody seam counter is retired with the sink', () => {
  assert.equal(isSeamCounter('seam.oob_custody.unbound'), false)
})
