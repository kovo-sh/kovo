/**
 * DBOP M2 (E7): the inclusive seq-span quiescence cursor (`proveOriginQuiesceBySeqSpan`) and the causal settlement tap.
 *
 *  - A span anchored on a host seq cursor (`anchorSeq = startSeq`, inclusive) proves quiesced with no warmup hop when no
 *    concurrent mutator wrote inside `[startSeq, endSeq]`, and fails closed when a foreign write landed AT `startSeq`,
 *    inside the span, was dispatched inside it and is still in flight, when the epoch is uncertain, or when the round's
 *    lease hold was yielded inside the span (a throttle sleep re-acquired a new token).
 *  - The settlement tap records the exact `CausalProofRequest` and kernel result per round (async-context scoped).
 *
 * Defensive QA verification only: in-memory host fact log, no network.
 */
import { ok } from '../src/server/core/fx/result.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import type {
  BoundKernel,
  CausalProofFacadeResult,
  CausalProofRequest,
} from '../src/server/kernel/index.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  proveOriginQuiesceBySeqSpan,
  roundQuiesceScopeOf,
  type ProveQuiesceSeqSpan,
  type ProveQuiesceWindow,
  type RoundQuiesceScope,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import {
  dbRowQuiesceRacesOf,
  openSettlementTap,
  tapSettlement,
  tappedSettlementKernel,
} from '../src/server/verify/coding-prove/prove-settlement-tenancy-tap.ts'

const ORIGIN = 'http://127.0.0.1:4100'
const SESSION = 'round-1'
const HOP_SCOPE: RoundQuiesceScope = {
  inScopeOrigins: new Set(),
  signInCredit: NO_SIGN_IN_CREDIT,
  leaseWindowOf: () => ({ kind: 'hop_lease' }),
}

const recorded = (factLog: HostFactLog) =>
  ({ kind: 'recorded', factLog, recordedIds: new Set<string>() }) as const

/** Record one hop through the run's dispatch ledger (as the live egress does); returns its fact seq. */
function hop(log: HostFactLog, exchangeId: string, method: string, path: string): number {
  const dispatch = originDispatchLedgerOf(log).dispatch(ORIGIN, method, { kind: 'canonical' })
  dispatch.admitted()
  const fact = log.recordExchange({
    exchangeId,
    method,
    origin: ORIGIN,
    pathAndQuery: path,
    status: 200,
  })
  dispatch.recorded(fact)
  dispatch.settle()
  return fact.seq
}

/** The host cursor: the fact-log high-water sampled before the bracket's first read (no warmup hop sent). */
const cursorOf = (log: HostFactLog): number =>
  Math.max(0, ...log.orderedExchanges().map(f => f.seq))

const span = (
  startSeq: number,
  endSeq: number,
  heldTokens: readonly string[] = [],
): ProveQuiesceSeqSpan => ({
  startSeq,
  endSeq,
  anchorOrigin: ORIGIN,
  universes: { kind: 'only', ids: new Set(['canonical']) },
  opening: { kind: 'cursor', heldTokens },
})

function proofOf(w: ProveQuiesceWindow) {
  assert.equal(w.kind, 'run_window')
  if (w.kind !== 'run_window') throw new Error('unreachable')
  return w.proof
}

describe('DBOP M2: inclusive seq-span quiescence cursor', () => {
  it('quiesced with zero warmup hops when nothing foreign wrote inside [startSeq, endSeq]', () => {
    const log = new HostFactLog()
    hop(log, 'seed', 'POST', '/api/seed') // before the cursor: epochStart only
    const startSeq = cursorOf(log) + 1
    const probe = hop(log, 'probe', 'GET', '/api/notes/7')
    const write = hop(log, 'own-write', 'POST', '/api/notes')
    const round = [{ exchangeId: 'probe' }, { exchangeId: 'own-write' }]
    assert.equal(probe, startSeq, 'the probe itself lands at the cursor: no warmup anchor exists')
    const proof = proofOf(
      proveOriginQuiesceBySeqSpan(recorded(log), round, span(startSeq, write), HOP_SCOPE),
    )
    assert.deepEqual(proof, {
      kind: 'broker_origin_quiesced',
      epochStart: 1,
      epochEnd: 2,
      ownMutatingExchanges: 1,
      foreignMutationsInWindow: 0,
      uncertainEpoch: false,
    })
    assert.equal(originQuiesceReject(proof, 'write'), null)
    assert.equal(originQuiesceReject(proof, 'read'), null)
  })

  it('a read-only bracket (no own mutation) is quiesced in read mode', () => {
    const log = new HostFactLog()
    const startSeq = cursorOf(log) + 1
    const end = hop(log, 'probe', 'GET', '/api/notes/7')
    const proof = proofOf(
      proveOriginQuiesceBySeqSpan(
        recorded(log),
        [{ exchangeId: 'probe' }],
        span(startSeq, end),
        HOP_SCOPE,
      ),
    )
    assert.equal(originQuiesceReject(proof, 'read'), null)
  })

  it('a foreign write landed exactly AT startSeq is inside the window (inclusive anchor)', () => {
    const log = new HostFactLog()
    const startSeq = cursorOf(log) + 1
    assert.equal(hop(log, 'sibling', 'DELETE', '/api/notes/7'), startSeq)
    const end = hop(log, 'probe', 'GET', '/api/notes/7')
    const proof = proofOf(
      proveOriginQuiesceBySeqSpan(
        recorded(log),
        [{ exchangeId: 'probe' }],
        span(startSeq, end),
        HOP_SCOPE,
      ),
    )
    assert.equal(proof.kind === 'broker_origin_quiesced' && proof.foreignMutationsInWindow, 1)
    assert.equal(originQuiesceReject(proof, 'read'), 'foreign_mutations_in_window')
  })

  it('a foreign write inside (startSeq, endSeq) or still in flight fails closed', () => {
    const log = new HostFactLog()
    const startSeq = cursorOf(log) + 1
    hop(log, 'probe', 'GET', '/api/notes/7')
    hop(log, 'sibling', 'PATCH', '/api/notes/7')
    const end = hop(log, 'readback', 'GET', '/api/notes/7')
    const round = [{ exchangeId: 'probe' }, { exchangeId: 'readback' }]
    const inside = proofOf(
      proveOriginQuiesceBySeqSpan(recorded(log), round, span(startSeq, end), HOP_SCOPE),
    )
    assert.equal(originQuiesceReject(inside, 'read'), 'foreign_mutations_in_window')

    const clean = new HostFactLog()
    const s2 = cursorOf(clean) + 1
    hop(clean, 'probe', 'GET', '/api/notes/7')
    const inFlight = originDispatchLedgerOf(clean).dispatch(ORIGIN, 'POST', { kind: 'canonical' })
    inFlight.admitted() // on the wire, never answered before the mint
    const e2 = hop(clean, 'readback', 'GET', '/api/notes/7')
    const flying = proofOf(
      proveOriginQuiesceBySeqSpan(recorded(clean), round, span(s2, e2), HOP_SCOPE),
    )
    assert.equal(originQuiesceReject(flying, 'read'), 'foreign_mutations_in_window')
    inFlight.settle()
  })

  it('a foreign write that landed before the cursor, or a foreign read inside the span, stays outside', () => {
    const log = new HostFactLog()
    hop(log, 'sibling-early', 'POST', '/api/notes')
    const startSeq = cursorOf(log) + 1
    hop(log, 'probe', 'GET', '/api/notes/7')
    hop(log, 'sibling-read', 'GET', '/api/notes')
    const end = hop(log, 'readback', 'GET', '/api/notes/7')
    const round = [{ exchangeId: 'probe' }, { exchangeId: 'readback' }]
    const proof = proofOf(
      proveOriginQuiesceBySeqSpan(recorded(log), round, span(startSeq, end), HOP_SCOPE),
    )
    assert.equal(proof.kind === 'broker_origin_quiesced' && proof.epochStart, 1)
    assert.equal(originQuiesceReject(proof, 'read'), null)
  })

  it('an uncertain lease epoch mints uncertainEpoch (kernel fails it closed)', () => {
    const log = new HostFactLog()
    const startSeq = cursorOf(log) + 1
    const end = hop(log, 'probe', 'GET', '/api/notes/7')
    const scope: RoundQuiesceScope = {
      inScopeOrigins: new Set(),
      signInCredit: NO_SIGN_IN_CREDIT,
      leaseWindowOf: () => ({ kind: 'round_lease', uncertainEpoch: true, heldTokens: ['tok-1'] }),
    }
    const proof = proofOf(
      proveOriginQuiesceBySeqSpan(
        recorded(log),
        [{ exchangeId: 'probe' }],
        span(startSeq, end, ['tok-1']),
        scope,
      ),
    )
    assert.equal(originQuiesceReject(proof, 'read'), 'origin_quiesce_uncertain_epoch')
  })

  it('a round hold yielded inside the span (throttle sleep, new token) voids the cursor span', () => {
    const log = new HostFactLog()
    const held = (leaseToken: string) => ({ state: { kind: 'held', leaseToken }, forkId: null })
    const leases = new Map([[ORIGIN, held('tok-1')]])
    const counters: string[] = []
    const core = {
      originQuiesce: { kind: 'bound', snapshot: () => ok({ uncertainEpoch: false }) },
      roundLeases: new Map([[SESSION, leases]]),
      onCounter: (c: string) => counters.push(c),
      allowedOrigins: new Set<string>(),
    } as unknown as Parameters<typeof roundQuiesceScopeOf>[0]
    const scope = roundQuiesceScopeOf(core, SESSION, 'none')
    const startSeq = cursorOf(log) + 1
    const end = hop(log, 'probe', 'GET', '/api/notes/7')
    const continuous = proofOf(
      proveOriginQuiesceBySeqSpan(
        recorded(log),
        [{ exchangeId: 'probe' }],
        span(startSeq, end, ['tok-1']),
        scope,
      ),
    )
    assert.equal(originQuiesceReject(continuous, 'read'), null, 'a continuous hold stays quiesced')

    leases.set(ORIGIN, held('tok-2')) // yielded across a throttle sleep, re-acquired as a new hold
    const yielded = proofOf(
      proveOriginQuiesceBySeqSpan(
        recorded(log),
        [{ exchangeId: 'probe' }],
        span(startSeq, end, ['tok-1']),
        scope,
      ),
    )
    assert.deepEqual(yielded, { kind: 'unquiesced', reason: 'round_lease_yielded_in_span' })
    leases.delete(ORIGIN) // yielded and never re-acquired
    const released = proofOf(
      proveOriginQuiesceBySeqSpan(
        recorded(log),
        [{ exchangeId: 'probe' }],
        span(startSeq, end, ['tok-1']),
        scope,
      ),
    )
    assert.equal(originQuiesceReject(released, 'read'), 'origin_unquiesced')
    assert.deepEqual(counters, [])
  })

  it('a malformed span fails closed; an unbound run log stays a single-worker transcript', () => {
    const log = new HostFactLog()
    hop(log, 'probe', 'GET', '/api/notes/7')
    for (const bad of [span(3, 2), span(-1, 1), span(0.5, 1)])
      assert.deepEqual(proofOf(proveOriginQuiesceBySeqSpan(recorded(log), [], bad, HOP_SCOPE)), {
        kind: 'unquiesced',
        reason: 'quiesce_seq_span_malformed',
      })
    assert.equal(
      proveOriginQuiesceBySeqSpan(
        { kind: 'unbound', reason: 'no_run_log' },
        [],
        span(1, 1),
        HOP_SCOPE,
      ).kind,
      'single_worker_transcript',
    )
  })
})

const RACE_RESULT = {
  family: 'cross_tenant',
  ok: false,
  confirmed: false,
  rejectCode: 'causal_boundary_uncontrolled',
  unsat: {
    ok: false,
    kind: 'primitive',
    primitive: 'typed_state_delta',
    reason: 'db_row_diff_origin_not_quiesced',
    nextMove: 'witness_dimension_control',
  },
} as unknown as CausalProofFacadeResult
const OTHER_RESULT = {
  ...RACE_RESULT,
  unsat: { ...(RACE_RESULT as { unsat: object }).unsat, reason: 'db_row_diff_window_intruded' },
} as unknown as CausalProofFacadeResult

function fakeKernel(): BoundKernel {
  return {
    judgeRecordedTenancy: () => ({ confirmed: false }),
    evaluateCausalProof: (r: { readonly tag: string }) =>
      r.tag.startsWith('race') ? RACE_RESULT : OTHER_RESULT,
  } as unknown as BoundKernel
}
const req = (tag: string) => ({ tag }) as unknown as CausalProofRequest

describe('DBOP M2: causal settlement tap', () => {
  it('captures the exact DB-bracket request and kernel result, only inside a tapped phase', () => {
    const tapped = tappedSettlementKernel(fakeKernel())
    const tap = openSettlementTap()
    const r = req('race-1')
    const result = tapSettlement(tap, () => tapped.evaluateCausalProof(r))
    assert.equal(result, RACE_RESULT, 'the settlement reads the kernel result as-is')
    assert.equal(tap.causal.length, 1)
    assert.equal(tap.causal[0]!.request, r)
    tapped.evaluateCausalProof(req('race-outside'))
    assert.equal(tap.causal.length, 1, 'outside a tapped phase nothing is recorded')
    assert.deepEqual(
      dbRowQuiesceRacesOf(tap).map(e => e.request),
      [r],
    )
  })

  it('isolates concurrent rounds and filters only quiesce-race rejects', async () => {
    const tapped = tappedSettlementKernel(fakeKernel())
    const [a, b] = [openSettlementTap(), openSettlementTap()]
    const tick = () => new Promise(resolve => setImmediate(resolve))
    await Promise.all([
      tapSettlement(a, async () => {
        tapped.evaluateCausalProof(req('race-a'))
        await tick()
        tapped.evaluateCausalProof(req('intruded-a'))
      }),
      tapSettlement(b, async () => {
        await tick()
        tapped.evaluateCausalProof(req('intruded-b'))
      }),
    ])
    assert.deepEqual(
      a.causal.map(e => (e.request as unknown as { tag: string }).tag),
      ['race-a', 'intruded-a'],
    )
    assert.deepEqual(
      b.causal.map(e => (e.request as unknown as { tag: string }).tag),
      ['intruded-b'],
    )
    assert.equal(dbRowQuiesceRacesOf(a).length, 1)
    assert.equal(dbRowQuiesceRacesOf(b).length, 0)
    assert.equal(a.tenancy.length + b.tenancy.length, 0)
  })
})
