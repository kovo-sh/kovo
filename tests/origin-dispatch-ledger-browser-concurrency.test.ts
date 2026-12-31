/**
 * EP-W0 M4a: honest browser pre-send dispatch spans on the run dispatch-order ledger, and no fabricated completion-order
 * (`seq - 1`) send mark once the ledger has observed concurrent execution.
 *
 * 1. A concurrent `kovo.browser` page write opened (pre-send, through the real wire-tap span helper bound by the run's
 *    visit recorder) mid-window and landing after the readback keeps its true send mark: it overlaps the window, which
 *    rejects `foreign_mutations_in_window`. Clean twin: the same write opened after the readback landed never counts.
 * 2. A fact no dispatch covered, recorded under observed `concurrent_live`, is `unstamped`: it counts as overlapping the
 *    window (never skipped as post-window) and never orders on the run axis; under `serial_retest` (zero overlap)
 *    completion order still stands.
 * 3. A browser hop aborted before broker admission settles in `queued` with no trace; one aborted after admission
 *    stays an abandoned overlap span.
 * 4. A retest hears the requests its run sends meanwhile (`scan-dispatch-feed.ts`), and of no other run.
 *
 * Defensive QA verification only: in-memory host facts, no network.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import {
  openBrowserHopDispatch,
  type BrowserHopDispatch,
} from '../src/server/boundary/browser/wire-tap-dispatch-span.ts'
import type { BrokerExchangeResult } from '../src/server/boundary/transport/broker.ts'
import { egressUniverseOf } from '../src/server/core/ids/exchange-universe.ts'
import type { RuntimeForkDial } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import type { SeamCounter } from '../src/server/core/ports/run-graph.ts'
import { createBrowserVisitRecorder } from '../src/server/engine/live-browser-visit-recorder.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { originQuiesceReject } from '../src/server/kernel/support/tenancy-window-soundness.ts'
import {
  OriginDispatchLedger,
  originDispatchLedgerOf,
  UNSTAMPED_DISPATCH_AFTER_SEQ,
} from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import {
  judgedQuiesceSpan,
  proveOriginQuiesceWindow,
  type ProveQuiesceWindow,
  NO_SIGN_IN_CREDIT,
} from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { retestFactLogOf } from '../src/server/verify/replay/replay-prove-retest.ts'
import { hearScanDispatches, shareScanDispatches } from '../src/server/verify/scan-dispatch-feed.ts'

const ORIGIN = 'http://127.0.0.1:4100'

function member(id: string, method: string, path: string): RecordedProveExchange {
  return {
    exchangeId: id,
    seq: 0,
    origin: ORIGIN,
    method,
    path,
    pathAndQuery: path,
    query: {},
    rawRequestUrl: `${ORIGIN}${path}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'org_a_owner',
    actorTenant: null,
    actorRole: null,
    credentialFingerprint: null,
    usedHandles: [],
  }
}

const ROUND = [member('a1', 'POST', '/api/items'), member('a2', 'GET', '/api/items/it-1')]
const HOP_LEASE = () => ({ kind: 'hop_lease' }) as const
const recorded = (factLog: HostFactLog) =>
  ({ kind: 'recorded', factLog, recordedIds: new Set<string>() }) as const

const proofOf = (w: ProveQuiesceWindow) => {
  assert.equal(w.kind, 'run_window')
  if (w.kind !== 'run_window' || w.proof.kind !== 'broker_origin_quiesced')
    throw new Error('expected a minted broker_origin_quiesced proof')
  return w.proof
}

const windowOf = (log: HostFactLog) =>
  proofOf(
    proveOriginQuiesceWindow(recorded(log), ROUND, judgedQuiesceSpan(ROUND), {
      inScopeOrigins: new Set(),
      signInCredit: NO_SIGN_IN_CREDIT,
      leaseWindowOf: HOP_LEASE,
    }),
  )

/** One probe hop through the run's dispatch ledger (as the live egress does). */
function probeHop(log: HostFactLog, exchangeId: string, method: string, path: string): void {
  const dispatch = originDispatchLedgerOf(log).dispatch(ORIGIN, method, { kind: 'canonical' })
  dispatch.admitted()
  dispatch.recorded(
    log.recordExchange({ exchangeId, method, origin: ORIGIN, pathAndQuery: path, status: 200 }),
  )
  dispatch.settle()
}

/** A rendered-visit page write exchange as the broker hands it to the wire tap (anonymous, full request body). */
const pageWrite = (path: string): BrokerExchangeResult =>
  ({
    origin: ORIGIN,
    method: 'POST',
    pathAndQuery: path,
    personaHandle: null,
    status: 200,
    reqHeaders: { 'content-type': 'application/json' },
    reqBody: { text: '{}', truncated: false },
    respHeaders: { 'content-type': 'application/json' },
    body: '{}',
    durationMs: 3,
  }) as unknown as BrokerExchangeResult

/** A run fact log with the run's visit recorder bound (it binds the wire tap's opener to the run scope). */
function browserRun() {
  const scopePolicy = { runId: 'ep-w0-run' } as never
  const log = new HostFactLog()
  const counters: SeamCounter[] = []
  let n = 0
  const recorder = createBrowserVisitRecorder({
    chargeUnrecorded: () => undefined,
    grant: { personas: new Map(), scopePolicy },
    count: name => counters.push(name),
    factLog: log,
    persist: () => `page_${(n += 1)}`,
    liveRoleDenial: { ledger: new LiveRoleDenialLedger({}) },
  })
  // A scoped-browser grant spreads the run grant: the hop carries the same scope object.
  const openHop = (grant: { readonly scopePolicy?: never } = { scopePolicy }): BrowserHopDispatch =>
    openBrowserHopDispatch({
      grant,
      url: new URL(`${ORIGIN}/api/reset`),
      method: 'POST',
      assetHydration: false,
      universe: { kind: 'canonical' },
    })
  return { log, recorder, counters, openHop }
}

describe('browser pre-send dispatch spans on the run ledger', () => {
  it('a page write dispatched mid-window and landing after the readback overlaps the window (vetoes)', () => {
    const run = browserRun()
    probeHop(run.log, 'a1', 'POST', '/api/items') // anchor, seq 1
    const hop = run.openHop() // pre-send, before the broker: queued
    hop.onQuiesceAdmitted() // the broker's barrier admitted the page write: on the wire
    probeHop(run.log, 'a2', 'GET', '/api/items/it-1') // readback, seq 2
    // The page write lands AFTER the readback (fact seq 3) and is closed by the visit recorder.
    const x = pageWrite('/api/reset')
    hop.bind(x)
    const exchangeId = run.recorder.record(x, null)
    hop.settle()
    const fact = run.log.getExchange(exchangeId)!
    assert.ok(fact.seq > 2, 'the page write completed after the readback')
    const stamp = originDispatchLedgerOf(run.log).dispatchStampOf(fact)
    assert.deepEqual(stamp, { kind: 'dispatched', afterSeq: 1 })
    const proof = windowOf(run.log)
    assert.equal(proof.foreignMutationsInWindow, 1)
    assert.equal(originQuiesceReject(proof, 'write'), 'foreign_mutations_in_window')
    assert.ok(run.counters.includes('dispatch_ledger.browser_dispatch_opened'))
  })

  it('clean twin: a page write dispatched after the readback landed never counts', () => {
    const run = browserRun()
    probeHop(run.log, 'a1', 'POST', '/api/items')
    probeHop(run.log, 'a2', 'GET', '/api/items/it-1')
    const hop = run.openHop()
    hop.onQuiesceAdmitted()
    const x = pageWrite('/api/reset')
    hop.bind(x)
    run.recorder.record(x, null)
    hop.settle()
    const proof = windowOf(run.log)
    assert.equal(proof.foreignMutationsInWindow, 0)
    assert.equal(originQuiesceReject(proof, 'write'), null)
  })

  it('a grant of another run scope and passive asset hydration open nothing', () => {
    const run = browserRun()
    const foreignScope = run.openHop({ scopePolicy: { runId: 'other-run' } as never })
    foreignScope.onQuiesceAdmitted()
    foreignScope.settle()
    const unscoped = run.openHop({})
    unscoped.onQuiesceAdmitted()
    unscoped.settle()
    const asset = openBrowserHopDispatch({
      grant: { scopePolicy: undefined },
      url: new URL(`${ORIGIN}/main.js`),
      method: 'GET',
      assetHydration: true,
      universe: { kind: 'canonical' },
    })
    asset.onQuiesceAdmitted()
    asset.settle()
    assert.deepEqual(originDispatchLedgerOf(run.log).unrecorded(), [])
    assert.deepEqual(run.counters, [])
  })
})

describe('a finding tried again while the run goes on', () => {
  /** The retest's own list, joined to its run as `retestPersistedProveArtifact` joins it. */
  const retestOf = (t: TestContext, runId: string): HostFactLog => {
    const again = retestFactLogOf({ personas: new Map() })
    t.after(hearScanDispatches(runId, again))
    return again
  }
  const verdictOf = (log: HostFactLog) => originQuiesceReject(windowOf(log), 'write')

  it('hears of the write that a page of the run makes meanwhile', t => {
    const run = browserRun()
    t.after(shareScanDispatches('ep-w0-run', run.log))
    const again = retestOf(t, 'ep-w0-run')
    probeHop(again, 'a1', 'POST', '/api/items')
    const hop = run.openHop()
    hop.onQuiesceAdmitted()
    probeHop(again, 'a2', 'GET', '/api/items/it-1')
    hop.settle()
    assert.equal(originDispatchLedgerOf(run.log).unrecorded().length, 1, 'the run knows of it')
    assert.equal(originQuiesceReject(windowOf(again), 'write'), 'foreign_mutations_in_window')
  })

  it('hears of a write the app answered, of a worker whose scan joined after the retest', t => {
    const again = retestOf(t, 'ep-w0-late')
    const scan = new HostFactLog()
    t.after(shareScanDispatches('ep-w0-late', scan))
    probeHop(again, 'a1', 'POST', '/api/items')
    probeHop(scan, 's1', 'POST', '/api/reset')
    probeHop(again, 'a2', 'GET', '/api/items/it-1')
    assert.deepEqual(originDispatchLedgerOf(scan).unrecorded(), [], 'the run has its fact')
    assert.equal(verdictOf(again), 'foreign_mutations_in_window')
  })

  it('hears of a write already on the wire when it begins, and of one no barrier admitted', t => {
    for (const isAdmitted of [true, false]) {
      const runId = `ep-w0-wire-${isAdmitted}`
      const scan = new HostFactLog()
      t.after(shareScanDispatches(runId, scan))
      const write = originDispatchLedgerOf(scan).dispatch(ORIGIN, 'POST', { kind: 'canonical' })
      if (isAdmitted) write.admitted()
      const again = retestOf(t, runId)
      probeHop(again, 'a1', 'POST', '/api/items')
      probeHop(again, 'a2', 'GET', '/api/items/it-1')
      const [exchangeId, pathAndQuery] = ['s1', '/api/reset']
      const hop = { exchangeId, pathAndQuery, method: 'POST', origin: ORIGIN, status: 200 }
      write.recorded(scan.recordExchange(hop))
      write.settle()
      assert.equal(verdictOf(again), 'foreign_mutations_in_window', runId)
    }
  })

  it('clean twins: a write before or after it, a read, a refused hop, a fork, another run', t => {
    const scan = new HostFactLog()
    t.after(shareScanDispatches('ep-w0-quiet', scan))
    const other = new HostFactLog()
    t.after(shareScanDispatches('ep-w0-other', other))
    const again = retestOf(t, 'ep-w0-quiet')
    const ledger = originDispatchLedgerOf(scan)
    probeHop(scan, 's1', 'POST', '/api/reset')
    probeHop(again, 'a1', 'POST', '/api/items')
    probeHop(scan, 's2', 'GET', '/api/items')
    ledger.dispatch(ORIGIN, 'POST', { kind: 'canonical' }).settle() // refused at the barrier
    const dial = { forkId: 'kovo_fork_1' } as RuntimeForkDial
    const onFork = ledger.dispatch(ORIGIN, 'POST', egressUniverseOf(dial))
    onFork.admitted()
    onFork.settle()
    probeHop(other, 'o1', 'POST', '/api/reset')
    probeHop(again, 'a2', 'GET', '/api/items/it-1')
    probeHop(scan, 's3', 'POST', '/api/reset')
    assert.equal(verdictOf(again), null)
  })

  it('a retest with no active scan, or whose scan has ended, has only its own requests', t => {
    const scan = new HostFactLog()
    shareScanDispatches('ep-w0-ended', scan)()
    const again = retestOf(t, 'ep-w0-ended')
    probeHop(again, 'a1', 'POST', '/api/items')
    probeHop(scan, 's1', 'POST', '/api/reset')
    probeHop(again, 'a2', 'GET', '/api/items/it-1')
    assert.deepEqual(originDispatchLedgerOf(again).unrecorded(), [])
    assert.equal(originDispatchLedgerOf(again).mode, 'serial_retest')
    assert.equal(verdictOf(again), null)
  })
})

describe('no fabricated completion-order mark under observed concurrency', () => {
  it('an undispatched fact under concurrent_live is UNSTAMPED and fails closed as overlapping', () => {
    const log = new HostFactLog()
    const ledger = originDispatchLedgerOf(log)
    probeHop(log, 'a1', 'POST', '/api/items') // anchor, seq 1
    // Two dispatches open at once: the ledger observes the overlap (mode flips, permanently).
    const x = ledger.dispatch(ORIGIN, 'GET', { kind: 'canonical' })
    const y = ledger.dispatch(ORIGIN, 'GET', { kind: 'canonical' })
    assert.equal(ledger.mode, 'concurrent_live')
    x.settle()
    y.settle()
    probeHop(log, 'a2', 'GET', '/api/items/it-1') // readback, seq 2
    // A writer that opened no dispatch records a foreign mutation landing after the readback.
    const foreign = log.recordExchange({
      exchangeId: 'f1',
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: '/api/reset',
      status: 200,
    })
    assert.equal(ledger.mode, 'concurrent_live')
    assert.deepEqual(ledger.dispatchStampOf(foreign), { kind: 'unstamped' })
    assert.equal(ledger.dispatchedAfterSeq(foreign), UNSTAMPED_DISPATCH_AFTER_SEQ)
    assert.notEqual(ledger.dispatchedAfterSeq(foreign), foreign.seq - 1)
    const proof = windowOf(log)
    assert.equal(proof.foreignMutationsInWindow, 1)
    assert.equal(originQuiesceReject(proof, 'write'), 'foreign_mutations_in_window')
  })

  it('serial_retest (zero observed overlap) keeps completion order for an undispatched fact', () => {
    const log = new HostFactLog()
    const ledger = originDispatchLedgerOf(log)
    probeHop(log, 'a1', 'POST', '/api/items')
    probeHop(log, 'a2', 'GET', '/api/items/it-1')
    const foreign = log.recordExchange({
      exchangeId: 'f1',
      method: 'POST',
      origin: ORIGIN,
      pathAndQuery: '/api/reset',
      status: 200,
    })
    assert.equal(ledger.mode, 'serial_retest')
    assert.deepEqual(ledger.dispatchStampOf(foreign), {
      kind: 'serial_completion',
      afterSeq: foreign.seq - 1,
    })
    assert.equal(windowOf(log).foreignMutationsInWindow, 0)
  })

  it('the observed mode is monotone: sequential dispatches after an overlap stay concurrent_live', () => {
    const ledger = new OriginDispatchLedger()
    const a = ledger.dispatch(ORIGIN, 'GET', { kind: 'canonical' })
    a.settle()
    assert.equal(ledger.mode, 'serial_retest')
    const b = ledger.dispatch(ORIGIN, 'GET', { kind: 'canonical' })
    const c = ledger.dispatch(ORIGIN, 'GET', { kind: 'canonical' })
    b.settle()
    c.settle()
    ledger.dispatch(ORIGIN, 'GET', { kind: 'canonical' }).settle()
    assert.equal(ledger.mode, 'concurrent_live')
  })
})

describe('browser hop abort before vs after broker admission', () => {
  it('aborted before admission: settles queued with no trace', () => {
    const run = browserRun()
    probeHop(run.log, 'a1', 'POST', '/api/items')
    const hop = run.openHop()
    hop.settle() // refused / aborted at the barrier: nothing reached the target
    probeHop(run.log, 'a2', 'GET', '/api/items/it-1')
    assert.deepEqual(originDispatchLedgerOf(run.log).unrecorded(), [])
    assert.equal(windowOf(run.log).foreignMutationsInWindow, 0)
  })

  it('aborted after admission: stays an abandoned overlap span (fail closed)', () => {
    const run = browserRun()
    probeHop(run.log, 'a1', 'POST', '/api/items')
    const hop = run.openHop()
    hop.onQuiesceAdmitted()
    hop.settle() // the broker threw mid-flight: no fact, the write may still have committed
    probeHop(run.log, 'a2', 'GET', '/api/items/it-1')
    const [span, ...rest] = originDispatchLedgerOf(run.log).unrecorded()
    assert.equal(rest.length, 0)
    assert.equal(span?.method, 'POST')
    assert.equal(span?.dispatchedAfterSeq, 1)
    const proof = windowOf(run.log)
    assert.equal(proof.foreignMutationsInWindow, 1)
    assert.equal(originQuiesceReject(proof, 'write'), 'foreign_mutations_in_window')
  })
})
