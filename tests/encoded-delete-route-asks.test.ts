/**
 * A delete verb written with percent-encoding in the route (`/%64elete`) is the same route to the app, so a shared
 * lab look-around never sends it as a harmless create, and a broad approval never covers it.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import { evaluateLeaseEligibility } from '../src/server/approval-pattern.ts'
import { sharedReconStateChangeRefusal } from '../src/server/boundary/transport/approval-judge-stages.ts'
import { requireCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'

const ORIGIN = requireCanonicalOrigin('http://127.0.0.1:4013')

const refusal = (pathAndQuery: string) =>
  sharedReconStateChangeRefusal(
    ORIGIN,
    {
      origin: ORIGIN,
      method: 'POST',
      effectiveMethod: 'POST',
      pathAndQuery,
      bodyPreview: '{}',
      headers: { 'content-type': 'application/json' },
      hasMultipart: false,
      multipartKind: 'none',
      isRceProof: false,
      isRaceBurst: false,
      hasCompressedBody: false,
      hasMethodOverride: false,
      mutationKind: 'rest_mutation' as never,
      hostFloor: 'medium',
    },
    pathAndQuery,
  )

const covered = (pathAndQuery: string) =>
  evaluateLeaseEligibility({
    scope: 'host_nondestructive',
    method: 'POST',
    pathAndQuery,
    body: '{}',
    headers: { 'content-type': 'application/json' },
  }).eligible

test('genuine: a plain create on the same subject is sent', () => {
  assert.equal(refusal('/api/invoices'), null)
  assert.equal(covered('/api/notes'), true)
  assert.equal(covered('/api/notes/caf%C3%A9'), true)
})

test('genuine: the plainly written delete route is refused', () => {
  assert.notEqual(refusal('/api/invoices/7/delete'), null)
  assert.equal(covered('/api/notes/7/delete'), false)
})

test('a shared look-around refuses the encoded delete route', () => {
  assert.notEqual(refusal('/api/invoices/7/%64elete'), null)
})

test('a broad approval does not cover the encoded delete route', () => {
  assert.equal(covered('/api/notes/7/%64elete'), false)
})
