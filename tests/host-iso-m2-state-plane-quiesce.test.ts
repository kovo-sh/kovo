/**
 * Host-isolation M2 (W0-M2b): one backing store served on two loopback origins (`127.0.0.1` and `localhost`) is ONE
 * unattested shared state plane. A proof round's quiesce lease and its proof-window mint share that plane domain:
 *   - the window counts a foreign mutation sent on the sibling origin inside the window (the kernel rejects it), where
 *     a per-origin key missed it (the shared-DB FP hole);
 *   - the round's lease holds every in-scope origin, so a foreign write on the sibling origin parks until round end and
 *     the clean window holds (0 FP, no recall loss);
 *   - the tenancy window end is the LAST verdict control after the anchor: never the opening, never an earlier control.
 * Real loopback HTTP server, real barrier, real fact log + dispatch ledger, untouched kernel reject.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { CANONICAL_DIAL } from '../src/server/verify/coding-prove/prove-fork-round-ledger.ts'
import assert from 'node:assert/strict'
import { request, createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, it } from 'node:test'
import { OriginQuiesceBarrierRegistry } from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import {
  releaseRoundQuiesce,
  roundQuiesceHoldOf,
} from '../src/server/verify/coding-prove/prove-round-origin-lease.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { originDispatchLedgerOf } from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  type ProveQuiesceSpan,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  statePlaneDomainOf,
  statePlaneDomainOrigins,
} from '../src/server/verify/coding-prove/prove-state-plane-domain.ts'
import { barrierQuiescePort, testProveHostCore } from './helpers/prove-host-test-ports.ts'
import { valueOf } from './helpers/result-arms.ts'

const SHARED_PLANE = { kind: 'unattested_shared_plane', reason: 'no_state_plane_attested' } as const

let server: Server
let rows: string[] = []
let A = '' // http://127.0.0.1:<port>
let B = '' // http://localhost:<port> (same server, same store)

before(async () => {
  server = createServer((req, res) => {
    let body = ''
    req.on('data', c => (body += c))
    req.on('end', () => {
      if (req.method === 'POST') rows.push(body)
      res.writeHead(200, { 'content-type': 'application/json' })
      res.end(JSON.stringify(rows))
    })
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  const { port } = server.address() as AddressInfo
  A = `http://127.0.0.1:${port}`
  B = `http://localhost:${port}`
})
after(() => {
  server.closeAllConnections()
  return new Promise<void>(resolve => server.close(() => resolve()))
})

/** One real loopback exchange, dispatched + recorded through the run's fact log and dispatch ledger. */
async function wire(
  log: HostFactLog,
  origin: string,
  method: 'GET' | 'POST',
  exchangeId: string,
  body = '',
): Promise<{ readonly ex: RecordedProveExchange; readonly rows: string[] }> {
  const d = originDispatchLedgerOf(log).dispatch(origin, method, { kind: 'canonical' })
  d.admitted()
  const url = new URL('/rows', origin)
  const text = await new Promise<string>((resolve, reject) => {
    const req = request(
      { hostname: url.hostname, port: url.port, path: '/rows', method, family: 4 },
      res => {
        let out = ''
        res.on('data', c => (out += c))
        res.on('end', () => resolve(out))
      },
    )
    req.on('error', reject)
    req.end(body)
  })
  d.recorded(log.recordExchange({ exchangeId, method, origin, pathAndQuery: '/rows', status: 200 }))
  d.settle()
  const ex = { exchangeId, seq: 0, origin, method, path: '/rows', pathAndQuery: '/rows' } as never
  return { ex, rows: JSON.parse(text) as string[] }
}

const recorded = (log: HostFactLog) =>
  ({ kind: 'recorded', factLog: log, recordedIds: new Set<string>() }) as const

function mint(
  log: HostFactLog,
  round: readonly RecordedProveExchange[],
  span: ProveQuiesceSpan,
  inScope: readonly string[],
) {
  const scope = {
    inScopeOrigins: new Set(inScope),
    signInCredit: NO_SIGN_IN_CREDIT,
    leaseWindowOf: () => ({ kind: 'hop_lease' }) as const,
  }
  const w = proveOriginQuiesceWindow(recorded(log), round, span, scope)
  assert.equal(w.kind, 'run_window')
  if (w.kind !== 'run_window' || w.proof.kind !== 'broker_origin_quiesced')
    throw new Error('broker_origin_quiesced run window expected')
  return w.proof
}

describe('state plane domain', () => {
  it('spans every in-scope origin (sorted) under the unattested shared plane; out-of-scope is its own', () => {
    const scope = new Set([B, A])
    const domain = statePlaneDomainOf(SHARED_PLANE, scope, B)
    assert.deepEqual(statePlaneDomainOrigins(domain), [A, B].sort())
    const asset = statePlaneDomainOf(SHARED_PLANE, scope, 'https://cdn.example.test')
    assert.deepEqual(statePlaneDomainOrigins(asset), ['https://cdn.example.test'])
  })
})

describe('window mint: a sibling-origin foreign write on the shared store', () => {
  it('counts it (kernel rejects); a per-origin key would have missed it', async () => {
    rows = []
    const log = new HostFactLog()
    const w1 = await wire(log, A, 'POST', 'w1', 'owner-row')
    await wire(log, B, 'POST', 'f1', 'foreign-row') // a sibling worker, other origin, same DB
    const r1 = await wire(log, A, 'GET', 'r1')
    assert.deepEqual(r1.rows, ['owner-row', 'foreign-row']) // the store really is shared
    const round = [w1.ex, r1.ex]
    const shared = mint(log, round, judgedQuiesceSpan(round), [A, B])
    assert.equal(shared.foreignMutationsInWindow, 1)
    assert.equal(originQuiesceReject(shared, 'write'), 'foreign_mutations_in_window')
    // The pre-fix per-origin key (no in-scope sibling) sees a clean window: the FP hole this closes.
    const perOrigin = mint(log, round, judgedQuiesceSpan(round), [])
    assert.equal(originQuiesceReject(perOrigin, 'write'), null)
  })

  it('clean twin: no foreign write holds, and an out-of-scope origin write never counts', async () => {
    rows = []
    const log = new HostFactLog()
    const w1 = await wire(log, A, 'POST', 'w1', 'owner-row')
    // A beacon POST to a passive asset host (outside the approved scope, its own plane) inside the window.
    const asset = 'https://cdn.example.test'
    const d = originDispatchLedgerOf(log).dispatch(asset, 'POST', { kind: 'canonical' })
    d.admitted()
    d.recorded(
      log.recordExchange({
        exchangeId: 'a1',
        method: 'POST',
        origin: asset,
        pathAndQuery: '/b',
        status: 204,
      }),
    )
    d.settle()
    const r1 = await wire(log, A, 'GET', 'r1')
    const round = [w1.ex, r1.ex]
    const proof = mint(log, round, judgedQuiesceSpan(round), [A, B])
    assert.equal(proof.foreignMutationsInWindow, 0)
    assert.equal(originQuiesceReject(proof, 'write'), null)
  })
})

describe('window end: the last verdict control after the anchor', () => {
  it('a foreign write before a later control counts; an earlier control never moves the opening', async () => {
    rows = []
    const log = new HostFactLog()
    await wire(log, B, 'POST', 'f0', 'pre-window') // before the anchor: epochStart, never foreign
    const c0 = await wire(log, A, 'GET', 'c0') // a control before the anchor
    const w1 = await wire(log, A, 'POST', 'w1', 'owner-row')
    const r1 = await wire(log, A, 'GET', 'r1')
    await wire(log, B, 'POST', 'f1', 'foreign-row')
    const c1 = await wire(log, A, 'GET', 'c1') // the last control the verdict reads
    const round = [c0.ex, w1.ex, r1.ex, c1.ex]
    const judged = [w1.ex, r1.ex]
    const judgedOnly = mint(log, round, judgedQuiesceSpan(judged), [A, B])
    assert.equal(judgedOnly.foreignMutationsInWindow, 0)
    const withControls = mint(log, round, { judged, verdictControls: [c0.ex, c1.ex] }, [A, B])
    assert.equal(withControls.foreignMutationsInWindow, 1)
    assert.equal(withControls.epochStart, judgedOnly.epochStart) // the opening stays at the anchor
    assert.equal(originQuiesceReject(withControls, 'write'), 'foreign_mutations_in_window')
    // Only the earlier control: the end stays at the readback (no control widens it past its own position).
    const earlyOnly = mint(log, round, { judged, verdictControls: [c0.ex] }, [A, B])
    assert.deepEqual(earlyOnly, judgedOnly)
  })
})

describe('round lease: the plane domain is held as one key', () => {
  it('parks a sibling-origin foreign write until round end; the window holds at 0 FP', async () => {
    rows = []
    const log = new HostFactLog()
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime).forRun('m2b-plane')
    const counters: string[] = []
    const core = testProveHostCore({
      evidence: recorded(log),
      targetOrigin: A,
      allowedOrigins: [A, B],
      originQuiesce: barrierQuiescePort(barrier, 'w0'),
      onCounter: name => void counters.push(name),
    })
    const round = {
      ...{ session: 'round-1', clock: new ProveRoundClock(liveHostRuntime) },
      caller: { kind: 'run_session' as const },
    }
    const signal = AbortSignal.timeout(5_000)
    const leaseToken = await roundQuiesceHoldOf(
      core,
      round,
      A,
      signal,
      'exclusive_prove',
      CANONICAL_DIAL,
    )
    assert.ok(leaseToken)
    assert.deepEqual([...core.roundLeases.get('round-1')!.keys()].sort(), [A, B].sort())
    assert.ok(counters.includes('coding_prove.quiesce.plane_domain_lease'))
    // A sibling worker's write on the OTHER origin of the same store.
    const foreignLease = barrier.openLease({ origin: B, workerId: 'w-foreign' })
    let foreignLanded = false
    const foreign = barrier
      .enterHop({
        origin: B,
        leaseToken: foreignLease,
        workerId: 'w-foreign',
        signal,
        mode: 'EXPLORE_MUTATION',
      })
      .then(valueOf)
      .then(async hop => {
        foreignLanded = true
        await wire(log, B, 'POST', 'f1', 'foreign-row')
        hop.release()
        barrier.releaseLease(foreignLease)
      })
    const hop = valueOf(
      await barrier.enterHop({
        ...{ origin: A, leaseToken, workerId: 'w0', signal },
        ...{ mode: 'EXCLUSIVE_PROVE', mutating: true },
      }),
    )
    const w1 = await wire(log, A, 'POST', 'w1', 'owner-row')
    hop.release()
    const r1 = await wire(log, A, 'GET', 'r1')
    assert.equal(foreignLanded, false)
    assert.deepEqual(r1.rows, ['owner-row'])
    const roundExchanges = [w1.ex, r1.ex]
    const proof = mint(log, roundExchanges, judgedQuiesceSpan(roundExchanges), [A, B])
    assert.equal(proof.foreignMutationsInWindow, 0)
    assert.equal(originQuiesceReject(proof, 'write'), null)
    releaseRoundQuiesce(core, 'round-1')
    await foreign
    assert.equal(foreignLanded, true)
    assert.deepEqual(rows, ['owner-row', 'foreign-row'])
    // Dispatched after the window end: the minted window still holds.
    const again = mint(log, roundExchanges, judgedQuiesceSpan(roundExchanges), [A, B])
    assert.equal(originQuiesceReject(again, 'write'), null)
    barrier.dispose()
  })
})
