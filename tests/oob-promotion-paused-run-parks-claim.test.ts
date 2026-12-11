/**
 * A claim-once OOB promotion handed to the converter while the run is not `running` (paused during the bounded
 * pre-report drain grace) is parked in the run's outbox, never silently dropped: it surfaces as unacked residue (the
 * drain-end coverage gap) and converts into a finding once the run is running again. Clean twin: a running run
 * converts the promotion directly with no deferral and no residue.
 *
 * Defensive QA verification only: host-owned fixture rows, no network.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import type { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { withUnackedPromotionGap } from '../src/server/orchestration/assignments/oob-drain.ts'
import { ExecVerifier, type ExecVerifyHost } from '../src/server/verify/inline/exec-verify.ts'
import type { OobReceiptFindingInput } from '../src/server/verify/inline/exec-verify-finding-store.ts'

const ORIGIN = 'http://127.0.0.1:4516'
const RUN_ID = 'run-oob-paused-claim'
const TOKEN = 'kovocanarypause0123456789abcdef'
const CANARY_ID = 'canary-pause-a'
const CARRIER_ID = 'ex-pause-carrier'

type Promotions = ReturnType<CanaryBroker['promoteLate']>
type RecordedEvent = { kind: string; meta: Record<string, unknown> }

function harness() {
  const state = { status: 'running' }
  const events: RecordedEvent[] = []
  const persisted: OobReceiptFindingInput[] = []
  const canaryRow = {
    id: CANARY_ID,
    runId: RUN_ID,
    token: TOKEN,
    purpose: `ssrf:prove_oob (${ORIGIN})`,
  }
  const storage = {
    db: { select: () => ({ from: () => ({ where: () => ({ get: () => canaryRow }) }) }) },
    run: (runId: string) => ({ id: runId, status: state.status, candidates: [], approved: [] }),
    event: (_runId: string, kind: string, _message: string, meta: Record<string, unknown>) => {
      events.push({ kind, meta })
    },
    findingsRepo: { findExchangesWithRequestCarrier: () => [] },
    getExchange: () => {
      throw new Error('carrier request body is recorded; exchange lookup must not run')
    },
  }
  const host = { storage, approvedOriginsSet: () => new Set([ORIGIN]) } as unknown as ExecVerifyHost
  const verifier = new ExecVerifier(host)
  verifier.persistReceiptFinding = (_run, input) => {
    persisted.push(input)
    return true
  }
  verifier.attestOobCustody(RUN_ID, {
    token: TOKEN,
    boundary: { tier: 'response_secret_readback', probeExchangeId: CARRIER_ID },
    carrier: {
      exchangeId: CARRIER_ID,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: '/api/hooks/test',
      status: 202,
      personaHandle: 'member_a',
      assignmentId: 'assign-1',
      reqHeaders: { 'content-type': 'application/json' },
      respHeaders: {},
      requestBody: JSON.stringify({ callbackUrl: `http://127.0.0.1:9999/c/${TOKEN}` }),
      responseBody: '{"queued":true}',
    },
  })
  return { verifier, events, persisted, state }
}

function latePromotion(): Promotions {
  const now = Date.now()
  return [
    {
      stage: 'late',
      latencyMs: 12_500,
      subscription: {
        id: 'sub-pause-1',
        runId: RUN_ID,
        canaryId: CANARY_ID,
        token: TOKEN,
        artifact: 'ssrf:prove_oob',
        status: 'promoted',
        immediateMs: 3_000,
        windowMs: 60_000,
        createdAt: now - 15_000,
        expiresAt: now + 45_000,
        promotedAt: now,
        callbackId: 'cb-pause-1',
      },
      callback: {
        callbackId: 'cb-pause-1',
        token: TOKEN,
        canaryId: CANARY_ID,
        protocol: 'http',
        method: 'GET',
        path: `/c/${TOKEN}`,
        remoteAddress: '127.0.0.1',
        headers: {},
        receivedAt: now,
      },
    },
  ] as unknown as Promotions
}

const deferrals = (events: RecordedEvent[]) =>
  events.filter(e => e.kind === 'oob.promotion_write_deferred')

describe('claim-once OOB promotion on a run that is not running', () => {
  test('a promotion claimed while the run is paused is parked, surfaces as a gap, and converts after resume', () => {
    const h = harness()
    h.state.status = 'paused'
    assert.equal(h.verifier.convertOobPromotions(RUN_ID, latePromotion()), 0)
    assert.equal(h.persisted.length, 0)
    assert.equal(
      h.verifier.unackedOobPromotions(RUN_ID),
      1,
      'the claimed promotion is parked, not dropped',
    )
    assert.equal(deferrals(h.events).length, 1)
    assert.equal(deferrals(h.events)[0]?.meta.subscriptionId, 'sub-pause-1')

    // Still paused: the parked claim is not re-deferred (one deferral per claim) and stays unacked.
    assert.equal(h.verifier.convertOobPromotions(RUN_ID, []), 0)
    assert.equal(h.verifier.unackedOobPromotions(RUN_ID), 1)
    assert.equal(deferrals(h.events).length, 1)
    const gap = withUnackedPromotionGap(
      { kind: 'drained', oobDrainMs: 0, promotedLate: 1, remaining: 0 },
      h.verifier.unackedOobPromotions(RUN_ID),
    )
    assert.equal(gap.degraded, true, 'residue finalizes as a coverage gap, never a clean report')

    h.state.status = 'running'
    assert.equal(h.verifier.convertOobPromotions(RUN_ID, []), 1)
    assert.equal(h.persisted.length, 1)
    assert.equal(h.persisted[0]?.subscriptionId, 'sub-pause-1')
    assert.equal(h.verifier.unackedOobPromotions(RUN_ID), 0)
  })

  test('clean twin: a running run converts the claim directly with no deferral and no residue', () => {
    const h = harness()
    assert.equal(h.verifier.convertOobPromotions(RUN_ID, latePromotion()), 1)
    assert.equal(h.persisted.length, 1)
    assert.equal(deferrals(h.events).length, 0)
    assert.equal(h.verifier.unackedOobPromotions(RUN_ID), 0)
  })
})
