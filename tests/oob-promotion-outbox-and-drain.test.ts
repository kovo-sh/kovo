/**
 * DA2-L08 P0-1 / P0-2: claim-once OOB promotions survive transient write failures (run-scoped outbox, retried until
 * a confirmed write, deferral telemetry, drain-end coverage gap), and a drain that stops with subscriptions still
 * pending returns a discriminated `timed_out` result that the final report records as an explicit coverage gap.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { RunNotFoundError } from '../src/server/core/ports/oob-drain.ts'

import type { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import {
  commitFinalReport,
  drainPendingOob,
  withUnackedPromotionGap,
  type FinalizeHost,
  type OobDrainResult,
} from '../src/server/orchestration/assignments/oob-drain.ts'
import type { Run } from '../src/server/store.ts'
import { ExecVerifier, type ExecVerifyHost } from '../src/server/verify/inline/exec-verify.ts'
import type { OobReceiptFindingInput } from '../src/server/verify/inline/exec-verify-finding-store.ts'

const ORIGIN = 'http://127.0.0.1:4515'
const RUN_ID = 'run-da2-outbox'
const TOKEN = 'kovocanaryda2a0123456789abcdef'
const CANARY_ID = 'canary-da2-a'
const CARRIER_ID = 'ex-da2-carrier'

type Promotions = ReturnType<CanaryBroker['promoteLate']>
type RecordedEvent = { kind: string; meta: Record<string, unknown> }

function busyError(): Error {
  return Object.assign(new Error('database is locked'), { code: 'SQLITE_BUSY' })
}

function harness(opts: { runLookup?: () => never } = {}) {
  const events: RecordedEvent[] = []
  const persisted: OobReceiptFindingInput[] = []
  const canaryRow = {
    id: CANARY_ID,
    runId: RUN_ID,
    token: TOKEN,
    purpose: `ssrf:prove_oob (${ORIGIN})`,
  }
  const storage = {
    db: {
      select: () => ({ from: () => ({ where: () => ({ get: () => canaryRow }) }) }),
    },
    run: (runId: string) => {
      if (opts.runLookup) opts.runLookup()
      return { id: runId, status: 'running', candidates: [], approved: [] }
    },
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
  let failWrites = 0
  verifier.persistReceiptFinding = (_run, input) => {
    if (failWrites > 0) {
      failWrites -= 1
      throw busyError()
    }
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
  return {
    verifier,
    events,
    persisted,
    failNextWrites: (n: number) => {
      failWrites = n
    },
  }
}

function latePromotion(): Promotions {
  const now = Date.now()
  return [
    {
      stage: 'late',
      latencyMs: 12_500,
      subscription: {
        id: 'sub-da2-1',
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
        callbackId: 'cb-da2-1',
      },
      callback: {
        callbackId: 'cb-da2-1',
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

describe('DA2-L08 P0-1 claim-once OOB promotion outbox', () => {
  test('a transient finding-write failure parks the claimed promotion and the next pass persists it', () => {
    const h = harness()
    h.failNextWrites(1)
    assert.equal(h.verifier.convertOobPromotions(RUN_ID, latePromotion()), 0)
    assert.equal(h.persisted.length, 0)
    assert.equal(
      h.verifier.unackedOobPromotions(RUN_ID),
      1,
      'claimed promotion must stay unacked, not be dropped',
    )
    const [deferred] = deferrals(h.events)
    assert.equal(deferred?.meta.phase, 'convert')
    assert.equal(deferred?.meta.subscriptionId, 'sub-da2-1')
    assert.match(String(deferred?.meta.error), /SQLITE_BUSY/)

    // The relay never re-surfaces a claimed promotion: the retry comes from the outbox alone.
    assert.equal(h.verifier.convertOobPromotions(RUN_ID, []), 1)
    assert.equal(h.persisted.length, 1)
    assert.equal(h.persisted[0]?.subscriptionId, 'sub-da2-1')
    assert.equal(h.verifier.unackedOobPromotions(RUN_ID), 0, 'acked only after the confirmed write')
  })

  test('repeated failures keep one entry per subscription and count attempts', () => {
    const h = harness()
    h.failNextWrites(3)
    h.verifier.convertOobPromotions(RUN_ID, latePromotion())
    h.verifier.convertOobPromotions(RUN_ID, [])
    h.verifier.convertOobPromotions(RUN_ID, [])
    assert.equal(h.verifier.unackedOobPromotions(RUN_ID), 1)
    assert.deepEqual(
      deferrals(h.events).map(e => e.meta.attempts),
      [1, 2, 3],
    )
    assert.equal(h.verifier.convertOobPromotions(RUN_ID, []), 1)
    assert.equal(h.verifier.unackedOobPromotions(RUN_ID), 0)
  })

  test('a transient run-lookup failure defers the whole batch instead of returning 0 silently', () => {
    let failing = true
    const h = harness({
      runLookup: () => {
        if (failing) throw busyError()
        return undefined as never
      },
    })
    assert.equal(h.verifier.convertOobPromotions(RUN_ID, latePromotion()), 0)
    assert.equal(h.verifier.unackedOobPromotions(RUN_ID), 1)
    assert.equal(deferrals(h.events)[0]?.meta.phase, 'run_lookup')
    failing = false
    assert.equal(h.verifier.convertOobPromotions(RUN_ID, []), 1)
    assert.equal(h.verifier.unackedOobPromotions(RUN_ID), 0)
  })

  test('a deleted run drops the batch (nothing to persist to) and run deletion clears the outbox', () => {
    const gone = harness({
      runLookup: () => {
        throw new RunNotFoundError()
      },
    })
    assert.equal(gone.verifier.convertOobPromotions(RUN_ID, latePromotion()), 0)
    assert.equal(gone.verifier.unackedOobPromotions(RUN_ID), 0)

    const h = harness()
    h.failNextWrites(1)
    h.verifier.convertOobPromotions(RUN_ID, latePromotion())
    assert.equal(h.verifier.unackedOobPromotions(RUN_ID), 1)
    h.verifier.clearOobCarriers(RUN_ID)
    assert.equal(h.verifier.unackedOobPromotions(RUN_ID), 0)
  })

  test('drain-end outbox residue becomes an explicit degraded coverage gap', () => {
    const clean: OobDrainResult = { kind: 'drained', oobDrainMs: 4, promotedLate: 1, remaining: 0 }
    assert.equal(withUnackedPromotionGap(clean, 0), clean)
    const gapped = withUnackedPromotionGap(clean, 2)
    assert.equal(gapped.degraded, true)
    assert.equal(gapped.errors?.[0]?.phase, 'promotion_write')
    assert.match(gapped.coverageGap ?? '', /promotion_write/)
  })
})

describe('DA2-L08 P0-2 discriminated OobDrainResult', () => {
  const relay = (pending: () => number) => ({
    promoteLate: () => [],
    pending: () => Array.from({ length: pending() }, (_, i) => ({ id: `s${i}` })),
  })

  test('grace window closing with pending subscriptions returns timed_out with the residue', async () => {
    let clock = 0
    const result = await drainPendingOob(
      relay(() => 2),
      'run-da2-timeout',
      {
        graceMs: 30,
        pollMs: 10,
        now: () => clock,
        sleep: async ms => {
          clock += ms
        },
      },
    )
    assert.equal(result.kind, 'timed_out')
    assert.ok(result.kind === 'timed_out' && result.remainingSubscriptions === 2)
    assert.equal(result.remaining, 2)
  })

  test('nothing left pending returns drained', async () => {
    let pending = 1
    const result = await drainPendingOob(
      relay(() => pending),
      'run-da2-drained',
      {
        graceMs: 30,
        pollMs: 10,
        now: () => 0,
        sleep: async () => {
          pending = 0
        },
      },
    )
    assert.deepEqual(result, { kind: 'drained', oobDrainMs: 0, promotedLate: 0, remaining: 0 })
  })

  function finalizeHarness(drain: OobDrainResult) {
    const run = {
      id: 'run-da2-final',
      status: 'running',
      phase: 'verification',
      goalRevision: 1,
      coordinatorId: 'coord-1',
    } as unknown as Run
    const written: { partial: boolean; gaps: string[]; message: string } = {
      partial: false,
      gaps: [],
      message: '',
    }
    const host: FinalizeHost = {
      storage: {
        run: () => run,
        transaction: fn => fn(),
        updateRun: () => ({ ...run, status: 'complete', phase: 'complete' }) as Run,
        writeReport: (_run, partial) => {
          written.partial = partial
          return 'report-1'
        },
        message: (_runId, _author, _role, body) => {
          written.message = body
        },
        workerList: () => [],
        db: {
          select: () => ({
            from: () => ({ where: () => ({ get: () => ({ body: { gaps: [] } }) }) }),
          }),
          update: () => ({
            set: (patch: { body: { gaps: string[] } }) => {
              written.gaps = patch.body.gaps
              return { where: () => ({ run: () => undefined }) }
            },
          }),
        } as unknown as FinalizeHost['storage']['db'],
      },
      relay: { promoteLate: () => [], pending: () => [] },
      draining: new Set(),
      lastDrain: new Map([[run.id, drain]]),
    }
    commitFinalReport(host, run)
    return written
  }

  test('a timed_out drain records an explicit coverage gap instead of a complete report', () => {
    const written = finalizeHarness({
      kind: 'timed_out',
      remainingSubscriptions: 3,
      oobDrainMs: 45_000,
      promotedLate: 0,
      remaining: 3,
    })
    assert.equal(written.partial, true)
    assert.equal(written.gaps.length, 1)
    assert.match(written.gaps[0] ?? '', /3 subscriptions still pending/)
    assert.match(written.message, /coverage gap/)
  })

  test('a drained result finalizes complete (clean twin)', () => {
    const written = finalizeHarness({
      kind: 'drained',
      oobDrainMs: 5,
      promotedLate: 1,
      remaining: 0,
    })
    assert.equal(written.partial, false)
    assert.deepEqual(written.gaps, [])
    assert.match(written.message, /complete report is ready/)
  })
})
