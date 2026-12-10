/**
 * Deep Audit R2 L01 P0-1 + L11 P0-1:
 *  - the durable-lease body scan is a discriminated result and fails closed on ambiguous / unscannable bodies;
 *  - every Tier-3 grant binds `headersDigest` + `assignmentId` and the legacy wildcard bridge is gone.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { scanLeaseBodyForDestructiveMutation } from '../src/server/approval-lease-body-scan.ts'
import {
  computeApprovalHeadersDigest,
  evaluateLeaseEligibility,
} from '../src/server/approval-pattern.ts'
import { StateChangeApprovalLedger } from '../src/server/boundary/transport/approval-judge.ts'
import { toTier3GroupGrant } from '../src/server/orchestration/run-actor-approvals.ts'
import {
  LEASE_BODY_SCAN_MAX_DEPTH,
  LEASE_BODY_SCAN_MAX_STEPS,
} from '../src/server/run-safety-budgets.ts'
import {
  consumeBurstInstance,
  planTier3ApprovalTargets,
  registerStateChangeGrant,
} from '../src/server/tier3-approval.ts'
import type { BurstApprovalInstances } from '../src/server/tier3-approval.ts'

const ORIGIN = 'https://app.example.test'
const JSON_CT = { 'content-type': 'application/json' }
const RUN = { id: 'run-da2', scopeRevision: 3 }

function hostLease(body: string) {
  return evaluateLeaseEligibility({
    scope: 'host_nondestructive',
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/v1/notes/42',
    body,
    headers: JSON_CT,
  })
}

describe('R2 L01 P0-1: lease body scan fails closed', () => {
  test('safe and destructive bodies classify as before', () => {
    assert.deepEqual(scanLeaseBodyForDestructiveMutation('{"title":"hello"}', 'application/json'), {
      kind: 'safe',
    })
    assert.equal(
      scanLeaseBodyForDestructiveMutation('{"op":"deleteAll"}', 'application/json').kind,
      'destructive',
    )
    assert.equal(
      scanLeaseBodyForDestructiveMutation('role=admin', 'application/x-www-form-urlencoded').kind,
      'destructive',
    )
    assert.deepEqual(scanLeaseBodyForDestructiveMutation('', 'application/json'), { kind: 'safe' })
  })

  test('strict-JSON rejections (duplicate / unicode-escaped keys) are ambiguous, never safe', () => {
    assert.equal(
      scanLeaseBodyForDestructiveMutation('{"title":"a","title":"b"}', 'application/json').kind,
      'ambiguous',
    )
    assert.equal(
      scanLeaseBodyForDestructiveMutation('{"\\u0072ole":"admin"}', 'application/json').kind,
      'ambiguous',
    )
    assert.equal(
      scanLeaseBodyForDestructiveMutation('[{"a":1}', 'application/json').kind,
      'ambiguous',
    )
  })

  test('walk-budget and depth exhaustion are unscannable, never safe', () => {
    const wide = JSON.stringify(Array.from({ length: LEASE_BODY_SCAN_MAX_STEPS + 8 }, () => ({})))
    assert.equal(scanLeaseBodyForDestructiveMutation(wide, 'application/json').kind, 'unscannable')
    // A destructive key hidden past the walk budget must not be silently skipped as safe.
    const hidden = JSON.stringify([
      ...Array.from({ length: LEASE_BODY_SCAN_MAX_STEPS + 8 }, () => ({})),
      { role: 'admin' },
    ])
    assert.notEqual(scanLeaseBodyForDestructiveMutation(hidden, 'application/json').kind, 'safe')
    let deep: unknown = { leaf: 1 }
    for (let i = 0; i < LEASE_BODY_SCAN_MAX_DEPTH + 4; i += 1) deep = { child: deep }
    assert.equal(
      scanLeaseBodyForDestructiveMutation(JSON.stringify(deep), 'application/json').kind,
      'unscannable',
    )
  })

  test('durable host lease refuses ambiguous/unscannable bodies and accepts a clean twin', () => {
    const clean = hostLease('{"title":"hello"}')
    assert.equal(clean.eligible, true, clean.reason ?? '')
    const dup = hostLease('{"title":"a","title":"b"}')
    assert.equal(dup.eligible, false)
    assert.equal(dup.code, 'body_unscannable')
    const wide = hostLease(
      JSON.stringify(Array.from({ length: LEASE_BODY_SCAN_MAX_STEPS + 8 }, () => ({}))),
    )
    assert.equal(wide.eligible, false)
    assert.equal(wide.code, 'body_unscannable')
    assert.equal(hostLease('{"op":"purge"}').code, 'body_destructive_mutation')
  })
})

describe('R2 L11 P0-1: Tier-3 grants are scoped to one assignment + header set', () => {
  const tenantA = { 'content-type': 'application/json', 'x-tenant-id': 'tenant-a' }
  const tenantB = { 'content-type': 'application/json', 'x-tenant-id': 'tenant-b' }
  const consumeInput = (headers: Record<string, string>, assignmentId: string) => ({
    runId: RUN.id,
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: '/api/items',
    scopeRevision: RUN.scopeRevision,
    personaHandle: null,
    body: '{"a":1}',
    headers,
    headersDigest: computeApprovalHeadersDigest(headers),
    assignmentId,
  })
  const grant = (ledger: StateChangeApprovalLedger, burst: BurstApprovalInstances, instances = 1) =>
    registerStateChangeGrant(ledger, burst, RUN, {
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/items',
      personaHandle: null,
      bodyPreview: '{"a":1}',
      headers: tenantA,
      headersDigest: computeApprovalHeadersDigest(tenantA),
      assignmentId: 'worker-a',
      instances,
    })

  test('another worker or another tenant header set can never consume the grant', () => {
    const ledger = new StateChangeApprovalLedger()
    grant(ledger, new Map())
    assert.equal(
      ledger.consume(consumeInput(tenantA, 'worker-b')),
      false,
      'cross-worker consumption refused',
    )
    assert.equal(
      ledger.consume(consumeInput(tenantB, 'worker-a')),
      false,
      'cross-tenant-header consumption refused',
    )
    assert.equal(
      ledger.consume(consumeInput({ 'content-type': 'application/json' }, 'worker-a')),
      false,
    )
    assert.equal(
      ledger.consume(consumeInput(tenantA, 'worker-a')),
      true,
      'exact scoped consumer is approved',
    )
    assert.equal(ledger.consume(consumeInput(tenantA, 'worker-a')), false, 'single use')
  })

  test('no legacy wildcard bridge: an unbound-looking grant never matches a header/assignment-bearing request', () => {
    const ledger = new StateChangeApprovalLedger()
    ledger.grant(
      {
        runId: RUN.id,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/items',
        scopeRevision: RUN.scopeRevision,
        personaHandle: null,
        body: '{"a":1}',
        headersDigest: null,
        assignmentId: 'worker-a',
      },
      { expiresAt: Date.now() + 60_000 },
    )
    assert.equal(ledger.consume(consumeInput(tenantA, 'worker-a')), false)
    assert.equal(ledger.size, 1)
  })

  test('race-burst instances carry the same scoping', () => {
    const burst: BurstApprovalInstances = new Map()
    grant(new StateChangeApprovalLedger(), burst, 2)
    const raceInput = (h: Record<string, string>, a: string) => ({
      ...consumeInput(h, a),
      isRaceBurst: false,
    })
    assert.equal(consumeBurstInstance(burst, raceInput(tenantA, 'worker-b')), false)
    assert.equal(consumeBurstInstance(burst, raceInput(tenantB, 'worker-a')), false)
    assert.equal(consumeBurstInstance(burst, raceInput(tenantA, 'worker-a')), true)
    assert.equal(consumeBurstInstance(burst, raceInput(tenantA, 'worker-a')), true)
    assert.equal(consumeBurstInstance(burst, raceInput(tenantA, 'worker-a')), false)
  })

  test('broker-group grants forward headersDigest + assignmentId', () => {
    const plan = planTier3ApprovalTargets(RUN, [
      {
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/items',
        headers: tenantA,
        body: '{"a":1}',
      },
    ])
    const target = plan.targets[0]!
    const g = toTier3GroupGrant(target, false, 'worker-a', 'apr-1')
    assert.equal(g.assignmentId, 'worker-a')
    assert.equal(g.headersDigest, computeApprovalHeadersDigest(tenantA))
    assert.equal(g.approvalId, 'apr-1')
  })

  test('HTTP/2 pseudo-headers are volatile and excluded from the digest', () => {
    assert.equal(
      computeApprovalHeadersDigest({
        ':authority': 'app.example.test',
        ':path': '/x',
        'x-tenant-id': 't1',
      }),
      computeApprovalHeadersDigest({ 'x-tenant-id': 't1' }),
    )
    assert.notEqual(
      computeApprovalHeadersDigest({ 'x-tenant-id': 't1' }),
      computeApprovalHeadersDigest({ 'x-tenant-id': 't2' }),
    )
  })
})
