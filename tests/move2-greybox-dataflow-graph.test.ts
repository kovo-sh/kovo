/**
 * Move 2: Live Grey-Box Structural Signal Harvesting.
 *
 * Fast class-level guard covering (Docker-free, real SQLite WAL `Store`, zero benchmark literals):
 *  1. Secret-free structural response signal harvesting in `resource-harvest.ts`
 *     (`await_async`, `hmac_sign`, `lifecycle_state`, `signed_url`) without ever leaking raw secret
 *     values, preserving `RESOURCE_SECRET_VALUE_RE`.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  classifyStructuralFieldEdgeKind,
  extractResourceRefsFromExchange,
  extractResponseStructuralSignals,
  isOpaqueResourceId,
} from '../src/server/resource-harvest.ts'

const API_ORIGIN = 'https://api.example.invalid'

// ============================================================================
// 1. Secret-free structural signal extraction (`resource-harvest.ts`)
// ============================================================================

test('extractResponseStructuralSignals classifies await_async, hmac_sign, signed_url, and lifecycle_state without ever returning raw secret values', () => {
  const jwtLike = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEiLCJyb2xlIjoiYWRtaW4ifQ.sigvalue123456'
  const rawSecret = 'whsec_test_never_leak_this_raw_secret_value_998877'
  assert.equal(isOpaqueResourceId(jwtLike), false, 'RESOURCE_SECRET_VALUE_RE must keep rejecting JWT values')

  const signals = extractResponseStructuralSignals({
    status: 202,
    pathAndQuery: '/api/v1/reports/generate',
    mediaType: 'application/json',
    respHeaders: {
      'X-Job-Id': 'job_8821',
      'X-Hub-Signature-256': `sha256=${rawSecret}`,
      'X-Request-Token': jwtLike,
      Location: '/api/v1/jobs/job_8821/status',
    },
    body: JSON.stringify({
      exportId: 'exp_4412',
      statusUrl: '/api/v1/exports/exp_4412/status',
      webhookSecret: rawSecret,
      downloadToken: jwtLike,
      orderId: 'ord_7711',
      approvalStatus: 'pending',
    }),
  })

  const serialized = JSON.stringify(signals)
  assert.equal(serialized.includes(rawSecret), false, 'raw secret value must NEVER appear in structural signals')
  assert.equal(serialized.includes(jwtLike), false, 'JWT value must NEVER appear in structural signals')
  assert.equal(serialized.includes('job_8821'), false, 'raw header value must NEVER appear in structural signals')

  assert.ok(signals.some(s => s.field === 'status:202' && s.edgeKind === 'await_async'))
  assert.ok(signals.some(s => s.field === 'x-job-id' && s.source === 'header' && s.edgeKind === 'await_async'))
  assert.ok(signals.some(s => s.field === 'location' && s.source === 'header' && s.edgeKind === 'await_async'))
  assert.ok(signals.some(s => s.field === 'x-hub-signature-256' && s.source === 'header' && s.edgeKind === 'hmac_sign'))
  assert.ok(signals.some(s => s.field === 'x-request-token' && s.source === 'header' && s.edgeKind === 'signed_url'))
  assert.ok(signals.some(s => s.field === 'exportId' && s.source === 'json' && s.edgeKind === 'await_async'))
  assert.ok(signals.some(s => s.field === 'statusUrl' && s.source === 'json' && s.edgeKind === 'await_async'))
  assert.ok(signals.some(s => s.field === 'webhookSecret' && s.source === 'json' && s.edgeKind === 'hmac_sign'))
  assert.ok(signals.some(s => s.field === 'downloadToken' && s.source === 'json' && s.edgeKind === 'signed_url'))
  assert.ok(signals.some(s => s.field === 'orderId' && s.source === 'json' && s.edgeKind === 'lifecycle_state'))
  assert.equal(classifyStructuralFieldEdgeKind(jwtLike, 'json'), null)

  // Verify extractResourceRefsFromExchange still rejects secrets while extracting opaque IDs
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

// ============================================================================
// 2. Phase-0 recon live JSON/header harvesting -> cross-route api_dependencies
//    + persisted `runtime_api_dependencies` catalog fact
// ============================================================================
