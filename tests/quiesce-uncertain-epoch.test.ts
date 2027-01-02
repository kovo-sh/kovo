/**
 * c111 W1-QuiesceType (Rung 1, <5s, $0): `uncertainEpoch` is a `boolean` the host mints, and every consumer fails
 * closed on `true`.
 *
 * 1. Kernel: `originQuiesceReject` returns `origin_quiesce_uncertain_epoch` for an otherwise-clean window with
 *    `uncertainEpoch: true`, and the clean twin (`false`) holds.
 * 2. Host: `proveOriginQuiesceWindow` threads the round lease's snapshot `uncertainEpoch` (a stalled drain retired one
 *    of the round's own in-flight writes) into the minted proof through `roundQuiesceScopeOf`. A `hop_lease` window
 *    and a clean lease stay certain. A snapshot that throws (the barrier was disposed) is uncertain.
 *
 * Defensive QA verification only: in-process fixtures, no network.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  originQuiesceReject,
  type OriginQuiesceProof,
} from '../src/server/kernel/support/tenancy-window-soundness.ts'
import type { ProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  ANY_UNIVERSE,
  originDispatchLedgerOf,
} from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  roundQuiesceScopeOf,
  type RoundQuiesceScope,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { barrierQuiescePort } from './helpers/prove-host-test-ports.ts'
import { valueOf } from './helpers/result-arms.ts'

const ORIGIN = 'https://app.test'
const SESSION = 'round-1'

const quiesced = (uncertainEpoch: boolean): OriginQuiesceProof => ({
  kind: 'broker_origin_quiesced',
  epochStart: 3,
  epochEnd: 4,
  ownMutatingExchanges: 1,
  foreignMutationsInWindow: 0,
  uncertainEpoch,
})

/** A round of one owner write then one read, recorded in a fresh run fact log through its dispatch ledger. */
function recordedRound() {
  const log = new HostFactLog()
  const ledger = originDispatchLedgerOf(log)
  const member = (id: string, method: string): RecordedProveExchange =>
    ({ exchangeId: id, seq: 0, origin: ORIGIN, method, path: '/', pathAndQuery: '/' }) as never
  for (const [exchangeId, method] of [
    ['w1', 'POST'],
    ['r1', 'GET'],
  ] as const) {
    const d = ledger.dispatch(ORIGIN, method, { kind: 'canonical' })
    d.admitted()
    d.recorded(
      log.recordExchange({ exchangeId, method, origin: ORIGIN, pathAndQuery: '/', status: 200 }),
    )
    d.settle()
  }
  const round = [member('w1', 'POST'), member('r1', 'GET')]
  const recordedIds: ReadonlySet<string> = new Set()
  return { evidence: { kind: 'recorded', factLog: log, recordedIds } as const, round }
}

type LeaseCore = Pick<
  ProveHostCore,
  'originQuiesce' | 'roundLeases' | 'onCounter' | 'allowedOrigins'
>

async function leasedCore(opts: { readonly retireOwnWrite: boolean }) {
  const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('c111-uncertain')
  const port = barrierQuiescePort(barrier, 'w0')
  assert.equal(port.kind, 'bound')
  if (port.kind !== 'bound') throw new Error('bound port expected')
  const signal = AbortSignal.timeout(1_000)
  const caller = { kind: 'test' } as never
  const token = await port.acquire(ORIGIN, signal, 'exclusive_prove', caller)
  if (opts.retireOwnWrite) {
    // The round's own write is still on the wire when its drain gives up: retired as an uncertain epoch.
    const own = await barrier.enterHop({
      origin: ORIGIN,
      leaseToken: token,
      workerId: 'w0',
      signal,
      mode: 'EXCLUSIVE_PROVE',
      mutating: true,
    })
    valueOf(own)
    assert.equal(valueOf(barrier.retireUncertainEpoch(token)), 1)
  }
  const counters: string[] = []
  const core: LeaseCore = {
    originQuiesce: port,
    roundLeases: new Map([
      [
        SESSION,
        new Map([[ORIGIN, { pending: Promise.resolve(token), settled: token, forkId: null }]]),
      ],
    ]),
    onCounter: name => void counters.push(name),
    allowedOrigins: new Set([ORIGIN]),
  }
  return { barrier, core, counters, token }
}

function mintedProof(scope: RoundQuiesceScope) {
  const { evidence, round } = recordedRound()
  const w = proveOriginQuiesceWindow(evidence, round, judgedQuiesceSpan(round), scope)
  assert.equal(w.kind, 'run_window')
  if (w.kind !== 'run_window' || w.proof.kind !== 'broker_origin_quiesced')
    throw new Error('expected a broker_origin_quiesced run window')
  return w.proof
}

describe('kernel: uncertainEpoch fails closed', () => {
  it('rejects an otherwise clean window with an uncertain epoch; the clean twin holds', () => {
    assert.equal(originQuiesceReject(quiesced(true), 'write'), 'origin_quiesce_uncertain_epoch')
    assert.equal(originQuiesceReject(quiesced(true), 'read'), 'origin_quiesce_uncertain_epoch')
    assert.equal(originQuiesceReject(quiesced(false), 'write'), null)
  })
})

describe('host: round lease uncertainEpoch threads into the minted proof', () => {
  it('a hop_lease window stays certain (the fact-log counts alone speak)', () => {
    const proof = mintedProof({
      inScopeOrigins: new Set([ORIGIN]),
      signInCredit: NO_SIGN_IN_CREDIT,
      leaseWindowOf: () => ({ kind: 'hop_lease' }),
    })
    assert.equal(proof.uncertainEpoch, false)
    assert.equal(originQuiesceReject(proof, 'write'), null)
  })

  it('a clean round lease stays certain', async () => {
    const { core, barrier, token } = await leasedCore({ retireOwnWrite: false })
    const proof = mintedProof(roundQuiesceScopeOf(core, SESSION, 'none'))
    assert.equal(proof.uncertainEpoch, false)
    assert.equal(originQuiesceReject(proof, 'write'), null)
    barrier.releaseLease(token)
  })

  it('a lease that retired an in-flight write mints uncertainEpoch: true (kernel rejects)', async () => {
    const { core, barrier, token } = await leasedCore({ retireOwnWrite: true })
    const proof = mintedProof(roundQuiesceScopeOf(core, SESSION, 'none'))
    assert.equal(proof.uncertainEpoch, true)
    assert.equal(originQuiesceReject(proof, 'write'), 'origin_quiesce_uncertain_epoch')
    barrier.releaseLease(token)
  })

  it('a session without a lease on the origin reads as hop_lease', async () => {
    const { core, barrier, token } = await leasedCore({ retireOwnWrite: true })
    assert.deepEqual(
      roundQuiesceScopeOf(core, 'other-round', 'none').leaseWindowOf([ORIGIN], ANY_UNIVERSE),
      {
        kind: 'hop_lease',
      },
    )
    assert.deepEqual(
      roundQuiesceScopeOf(core, SESSION, 'none').leaseWindowOf(
        ['https://other.test'],
        ANY_UNIVERSE,
      ),
      {
        kind: 'hop_lease',
      },
    )
    barrier.releaseLease(token)
  })

  it('a snapshot on a disposed barrier fails closed as uncertain and is counted', async () => {
    const { core, barrier, counters } = await leasedCore({ retireOwnWrite: false })
    barrier.dispose()
    assert.deepEqual(
      roundQuiesceScopeOf(core, SESSION, 'none').leaseWindowOf([ORIGIN], ANY_UNIVERSE),
      {
        kind: 'round_lease',
        uncertainEpoch: true,
        heldTokens: [...(core.roundLeases.get(SESSION)?.values() ?? [])].flatMap(
          h => h.settled ?? [],
        ),
      },
    )
    assert.equal(counters.length, 1)
    assert.match(counters[0]!, /^coding_prove\.quiesce\.snapshot_failed\./)
  })
})
