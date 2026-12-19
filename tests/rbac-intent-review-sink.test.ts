/**
 * Rung-1 (<5s, `$0`) pins for the c88 W0-C intent-review sink. A verified non-anonymous same-tenant
 * allow that the kernel cannot judge (`missing_role_restriction_premise`) becomes an `inconclusive`
 * `ObservedAccessReviewCell` and is rendered by the access-policy review rules. It is never a confirmed
 * verdict or finding. A probe whose credential custody was not delivered is excluded regardless of status.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { observedAccessReviewCell } from '../src/access-intent-review.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { checkCoverage } from '../src/server/core/ports/storage-upward.ts'
import { restrictAccessVerification } from '../src/server/storage/repos/runs-access-verification.ts'
import { observedAccessReviews } from '../src/server/storage/store-session-check-rules.ts'
import { recordIntentReviewCell } from '../src/server/verify/coding-prove/prove-rbac-intent-sink.ts'
import { settleProveIntraTenantRbac } from '../src/server/verify/coding-prove/prove-rbac-settlement.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  NO_SMALL_DOMAIN_K6,
  NO_WIRE_AUTH_CUSTODY,
  boundRoleWitnessTestPort,
} from './helpers/prove-host-test-ports.ts'

const PERSONAS = [
  { id: 'lead', tenant: 'tenant-a', role: 'owner' },
  { id: 'reader', tenant: 'tenant-a', role: 'viewer' },
]
const ok = { status: 200, body: { id: 7, name: 'n' } }

const mk = (
  id: string,
  persona: string,
  seq: number,
  response: { readonly status: number; readonly body: unknown },
  over: Partial<RecordedProveExchange> = {},
): RecordedProveExchange => ({
  exchangeId: id,
  seq,
  origin: 'http://o',
  method: 'post',
  path: '/api/settings/7',
  pathAndQuery: '/api/settings/7',
  query: {},
  rawRequestUrl: '/api/settings/7',
  rawRequestHeaders: { 'content-type': 'application/json' },
  rawRequestBody: '{"name":"n"}',
  requestHeaders: { 'content-type': 'application/json' },
  requestBody: '{"name":"n"}',
  requestJson: { name: 'n' },
  status: response.status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(response.body),
  responseJson: response.body,
  actorPersona: persona,
  actorTenant: 'tenant-a',
  actorRole: PERSONAS.find(p => p.id === persona)?.role ?? null,
  credentialFingerprint: `fp-${persona}`,
  usedHandles: [],
  ...over,
})

async function settle(exchanges: RecordedProveExchange[]) {
  const counters: string[] = []
  const out = await settleProveIntraTenantRbac(
    {
      kernel: createKernel(),
      personas: PERSONAS,
      personaInfoOf: p => PERSONAS.find(x => x.id === p) ?? { id: p, tenant: null, role: null },
      credentialFingerprintOf: p => `fp-${p}`,
      roleWitnesses: boundRoleWitnessTestPort(() => []),
      ensureAnonControl: async () => undefined,
      guardAnchors: { kind: 'unavailable', reason: 'test_no_source_repo' },
      scriptGuardAnchor: null,
      kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis_store' },
      onCounter: name => {
        counters.push(name)
      },
      hostOrder: () => ({ sentOrder: null, doneOrder: null }),
      factLogSeqOf: () => null,
      memberAlive: { kind: 'unavailable', reason: 'test_no_alive_seam' },
      smallDomainK6: NO_SMALL_DOMAIN_K6,
      wireAuthCustodyOf: NO_WIRE_AUTH_CUSTODY,
      originQuiesce: () => ({ kind: 'single_worker_transcript', reason: 'test_no_fact_log' }),
    },
    exchanges,
    { oracle: 'intra_tenant_rbac', script: '' },
    undefined,
    undefined,
  )
  return { out, counters }
}

describe('intra_tenant_rbac premise gap: observed allow sinks as an inconclusive review cell', () => {
  test('a verified same-tenant allow with no premise records one inconclusive cell, never a verdict', async () => {
    const { out, counters } = await settle([
      mk('x1', 'lead', 1, ok),
      mk('x2', 'reader', 2, ok, { roleTag: 'probe' }),
    ])
    assert.equal(out.reasonCode, 'missing_role_restriction_premise')
    assert.equal(out.confirmed, false)
    assert.equal(out.receipt, undefined)
    assert.equal(out.intentReview?.kind, 'recorded', JSON.stringify(out.intentReview))
    if (out.intentReview?.kind !== 'recorded') return
    const { cell } = out.intentReview
    assert.deepEqual(
      [cell.status, cell.method, cell.pathTemplate, cell.persona, cell.tenant, cell.role],
      ['inconclusive', 'POST', '/api/settings/:id', 'reader', 'tenant-a', 'viewer'],
    )
    assert.ok(counters.includes('coding_prove.rbac.intent_review.recorded'))
  })

  test('a probe the target denied reaches the kernel and records no cell (no observed allow)', async () => {
    const { out } = await settle([
      mk('x1', 'lead', 1, ok),
      mk('x2', 'reader', 2, { status: 403, body: { error: 'no' } }, { roleTag: 'probe' }),
    ])
    assert.equal(out.confirmed, false)
    assert.notEqual(out.failedStage, 'probe_denied_by_target')
    assert.equal(out.intentReview, undefined)
  })
})

describe('recordIntentReviewCell: custody-based exclusion, independent of status', () => {
  const run = (probe: RecordedProveExchange) => {
    const counters: string[] = []
    return { outcome: recordIntentReviewCell(probe, '/api/x', n => counters.push(n)), counters }
  }

  test('undelivered credential custody is excluded even on a 2xx answer', () => {
    const { outcome, counters } = run(
      mk('a', 'anonymous', 1, ok, { credentialFingerprint: null, actorRole: null }),
    )
    assert.deepEqual(outcome, { kind: 'excluded', reason: 'credential_custody_undelivered' })
    assert.deepEqual(counters, ['coding_prove.rbac.intent_review.credential_custody_undelivered'])
  })

  test('delivered custody with a 401 answer is not an allow (excluded, not custody)', () => {
    const { outcome } = run(mk('a', 'reader', 1, { status: 401, body: {} }))
    assert.deepEqual(outcome, { kind: 'excluded', reason: 'probe_not_allowed' })
  })

  test('a tenant-unbound actor is excluded', () => {
    const { outcome } = run(mk('a', 'reader', 1, ok, { actorTenant: null }))
    assert.deepEqual(outcome, { kind: 'excluded', reason: 'tenant_unbound' })
  })
})

describe('access-policy review rows from observed cells', () => {
  const origin = 'https://app.example.com'
  const cell = observedAccessReviewCell.parse({
    origin,
    method: 'POST',
    pathTemplate: '/api/settings/:id',
    persona: 'reader',
    tenant: 'tenant-a',
    role: 'viewer',
    observedStatus: 200,
    status: 'inconclusive',
  })

  test('a cell row stays inconclusive whatever a worker claims (no comparison to flip)', () => {
    const [review] = observedAccessReviews([cell])
    assert.ok(review)
    assert.equal(review.comparison, undefined)
    assert.equal(review.coverage.status, 'inconclusive')
    assert.equal(review.rule.id, 'access-policy')
    const claimed = checkCoverage(review, new Map([['access-policy:any', 'gap' as const]]))
    assert.equal(claimed.status, 'inconclusive')
  })

  const snapshot = {
    origin,
    recordedAt: '2026-12-14T00:00:00.000Z',
    expected: [{ caseId: 'c1', role: 'viewer', capability: 'edit', decision: 'deny' }],
    observed: [{ caseId: 'c1', decision: 'allow' }],
  }
  const sourceId = '00000000-0000-4000-8000-000000000001'
  const saved = JSON.stringify({
    origin,
    inputEvidence: [sourceId],
    exitStatus: 0,
    checks: [{ id: 'access-policy', caseId: 'c1', status: 'gap' }],
    comparisons: [{ id: 'access-policy:c1', observed: 'allow', baseline: { allowed: ['deny'] } }],
  })

  test('retained verification appends same-origin cells as inconclusive rows; foreign cells drop', () => {
    const foreign = { ...cell, origin: 'https://other.example.com' }
    const source = {
      id: sourceId,
      content: JSON.stringify({ origin, snapshot, intentReviews: [cell, foreign] }),
    }
    const out = restrictAccessVerification(saved, source, origin)
    assert.ok(out)
    assert.deepEqual(
      out.receipt.checks.map(c => [c.caseId ?? null, c.status]),
      [
        ['c1', 'gap'],
        [null, 'inconclusive'],
      ],
    )
    assert.equal(out.receipt.comparisons.length, 1)
  })

  test('an access record written before the sink (no intentReviews) still restricts unchanged', () => {
    const source = { id: sourceId, content: JSON.stringify({ origin, snapshot }) }
    const out = restrictAccessVerification(saved, source, origin)
    assert.deepEqual(
      out?.receipt.checks.map(c => c.status),
      ['gap'],
    )
  })
})
