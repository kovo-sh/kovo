/**
 * Move 2: secret-free object-identifier harvesting in `resource-harvest.ts` (preserves `RESOURCE_SECRET_VALUE_RE`).
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  extractResourceRefsFromExchange,
  isOpaqueResourceId,
} from '../src/server/resource-harvest.ts'

const API_ORIGIN = 'https://api.example.invalid'

// ============================================================================
// 1. Secret-free object-identifier harvesting (`resource-harvest.ts`)
// ============================================================================

test('extractResourceRefsFromExchange extracts opaque IDs and never returns raw secret values', () => {
  const jwtLike = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEiLCJyb2xlIjoiYWRtaW4ifQ.sigvalue123456'
  assert.equal(isOpaqueResourceId(jwtLike), false, 'RESOURCE_SECRET_VALUE_RE must keep rejecting JWT values')
  const refs = extractResourceRefsFromExchange({
    origin: API_ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/reports/generate',
    status: 202,
    mediaType: 'application/json',
    body: JSON.stringify({ orderId: 'ord_7711', tokenId: jwtLike }),
  })
  assert.ok(refs.some(r => r.resourceId === 'ord_7711'))
  assert.equal(refs.some(r => r.resourceId === jwtLike), false)
})
