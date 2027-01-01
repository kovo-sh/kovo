// @kernel
/**
 * R3-05 review: an inert control answered by a form redirect rests on the later readback, and that readback still clears
 * the writer gate. The corpus round is replayed on the kernel with both submits answered by a same-origin `303`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import {
  oobBoundaryPinCausalRequest,
  type OobBoundaryPin,
} from '../scripts/lib/legacy-oob-boundary-causal.ts'
import { settleCausalProofRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'

const CASE = new URL(
  './parity/corpus/r305-cc0405-c2-redirected-admin-importer-fp.json',
  import.meta.url,
)
const { oobBoundaryPins } = JSON.parse(readFileSync(CASE, 'utf8')) as {
  readonly oobBoundaryPins: readonly OobBoundaryPin[]
}

/** The pinned round, both submits redirected, written by `role`; the import page shows the document or only a state. */
function confirms(role: string | null, page: 'shows_document' | 'queued' = 'shows_document') {
  const { input } = oobBoundaryPins[0]!
  const { inertControl, boundary } = input
  assert.ok(inertControl && boundary?.probeReadback)
  const queued = { ...boundary.probeReadback, responseText: '{"id":7,"state":"queued"}' }
  const request = oobBoundaryPinCausalRequest({
    ...input,
    probe: { ...input.probe, carrierWriterPrivilege: role },
    inertControl: { ...inertControl, carrierWriterPrivilege: role },
    boundary: page === 'queued' ? { ...boundary, probeReadback: queued } : boundary,
  })
  const submits = new Set([inertControl.exchangeId, input.probe.exchangeId])
  const ledger = request.ledger.map(row =>
    submits.has(row.exchangeId)
      ? {
          ...row,
          status: 303,
          responseHeaders: { location: '/admin/imports/latest' },
          responseBody: '',
        }
      : row,
  )
  return settleCausalProofRequest({ ...request, ledger }).ok
}

test('FP: an admin, an owner or an unattested writer never confirms through the redirected control', () => {
  for (const role of ['admin', 'owner', null]) assert.equal(confirms(role), false, String(role))
})
test('FP: a member whose import page never shows the document does not confirm', () => {
  assert.equal(confirms('member', 'queued'), false)
})
test('TP twin: a member or viewer who reads the private document back confirms', () => {
  for (const role of ['member', 'viewer']) assert.equal(confirms(role), true, role)
})
