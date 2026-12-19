/**
 * Remediation header planes + complete-or-truncated body ADT:
 *
 *  (a) Stored-replay header rebuild and the safe-baseline control read the canonical `CREDENTIAL_HEADERS` /
 *      `HOP_BY_HOP_HEADERS` projections, so every credential carrier (`x-access-token`, `x-auth-token`,
 *      `x-session-token`, `proxy-authorization`) is stripped while request-shaping headers (`x-tenant-id`) survive.
 *  (b) A truncated `HopReplayResponseView` body never proves a declared capability absent: it fails closed as
 *      `RESPONSE_BODY_TRUNCATED`, while the complete clean twin is a proven non-emission.
 */
import assert from 'node:assert/strict'
import test from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { CausalEdgeBinding, HopReceipt } from '../src/server/composite-receipt.ts'
import { sha256Hex } from '../src/server/composite-receipt.ts'
// Binds the patch-workflow host port (hasVaultScrubbedToken / sha256Hex) before the split stages run.
import '../src/server/remediation/patch-workflow.ts'
import { buildSafeBaselineCandidate } from '../src/server/remediation/patch-workflow-baseline.ts'
import {
  inferEmittedCapabilitiesForHop,
  rebuildStoredReplayHeaders,
} from '../src/server/remediation/patch-workflow-context.ts'
import type { OriginalValueSlot } from '../src/server/remediation/patch-workflow-types.ts'

const CREDENTIAL_CARRIERS = {
  Authorization: 'Bearer a',
  'X-Access-Token': 'acc',
  'x-auth-token': 'auth',
  'x-session-token': 'sess',
  'Proxy-Authorization': 'Basic cA==',
} as const

const personaGrant = (): Grant =>
  ({
    personas: new Map([['alice', { handle: 'alice', headerName: 'authorization' }]]),
  }) as unknown as Grant

test('(a) rebuildStoredReplayHeaders strips every persona credential carrier and keeps x-tenant-id', () => {
  const { headers, redactedHeaders } = rebuildStoredReplayHeaders({
    rawHeaders: {
      ...CREDENTIAL_CARRIERS,
      'X-Tenant-Id': 't-1',
      'Keep-Alive': 'timeout=5',
      Host: 'example.test',
    },
    personaHandle: 'alice',
    grant: personaGrant(),
  })
  assert.deepEqual(headers, { 'X-Tenant-Id': 't-1' })
  assert.deepEqual(redactedHeaders, [])
})

test('(a) safe baseline control strips every credential carrier and transport framing', () => {
  const candidate = buildSafeBaselineCandidate({
    origin: 'http://127.0.0.1:9',
    method: 'GET',
    pathAndQuery: '/items',
    headers: { ...CREDENTIAL_CARRIERS, 'x-tenant-id': 't-1', upgrade: 'h2c' },
  })
  assert.deepEqual(candidate?.headers, { 'x-tenant-id': 't-1' })
})

const CAP = 'cap:hop_1:token'
const ORIGINAL = 'tok-original-123456'
const EDGE: CausalEdgeBinding = {
  kind: 'value_binding',
  fromHopId: 'hop-1',
  toHopId: 'hop-2',
  capabilityHandle: CAP,
  valueDigest: sha256Hex(ORIGINAL),
}
const HOP = {
  hopId: 'hop-1',
  surface: 'http',
  target: { origin: 'http://127.0.0.1:9', method: 'POST', pathAndQuery: '/session' },
  exchangeIds: [],
  oobEventIds: [],
  browserTraceIds: [],
  claimedDelta: 'mints a session token',
  producedCapabilities: [CAP],
  consumedCapabilities: [],
} as HopReceipt
const EDGE_KEY = 'hop-1->hop-2:value_binding'
const ORIG_SLOTS: ReadonlyMap<string, OriginalValueSlot> = new Map([
  [
    EDGE_KEY,
    {
      edgeKey: EDGE_KEY,
      capabilityHandle: CAP,
      originalValue: ORIGINAL,
      originalDigest: sha256Hex(ORIGINAL),
      slotSource: 'json',
      slotPath: 'data.token',
      appearsInConsumer: true,
    },
  ],
])

test('(b) truncated HopReplayResponseView fails closed RESPONSE_BODY_TRUNCATED; complete twin proves absence', () => {
  const json = { data: { other: 1 } }
  const text = JSON.stringify(json)
  const truncated = inferEmittedCapabilitiesForHop(
    HOP,
    [EDGE],
    { status: 200, body: { kind: 'truncated', prefix: text }, json, headers: {} },
    ORIG_SLOTS,
  )
  assert.equal(truncated.failClosed?.errorCode, 'RESPONSE_BODY_TRUNCATED')
  assert.equal(truncated.emitted.includes(CAP), false)
  const complete = inferEmittedCapabilitiesForHop(
    HOP,
    [EDGE],
    { status: 200, body: { kind: 'complete', text }, json, headers: {} },
    ORIG_SLOTS,
  )
  assert.equal(complete.failClosed, null)
  assert.deepEqual(complete.emitted, [])
})
