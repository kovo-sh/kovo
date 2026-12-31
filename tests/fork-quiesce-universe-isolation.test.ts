/**
 * Universe-keyed quiesce custody (G2): a lab fork's hops never wait on the live target's exclusive hold, never count in
 * a sibling universe's proof window, and never enter the canonical role-denial ledger. Negative controls: a mutation on
 * the SAME universe, or one whose universe no dispatch attested, still fails the window closed.
 *
 * Unmocked: the real broker dials real loopback apps (live target + forks) through the live egress transport, the wire
 * tap and the browser visit recorder, onto one real host fact log.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { describe, it, type TestContext } from 'node:test'
import {
  classifyBrowserHttpRequest,
  resolvePersonaForBrowserRequest,
} from '../src/server/boundary/browser/scoped-browser.ts'
import { HOP_LEASE_ONLY, interceptBrowserRequest } from '../src/server/boundary/browser/wire-tap.ts'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault-types.ts'
import type { BrokerExchangeResult, Grant } from '../src/server/boundary/transport/broker.ts'
import { BrokerOriginQuiesce } from '../src/server/boundary/transport/broker-origin-quiesce.ts'
import {
  OriginBudgetBreaker,
  resolveHostTimeoutConfig,
} from '../src/server/boundary/transport/origin-budget-breaker.ts'
import { UNTRACKED_DISPOSABLE_OBJECTS } from '../src/server/boundary/transport/run-disposable-objects.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import { egressUniverseOf } from '../src/server/core/ids/exchange-universe.ts'
import type { RuntimeForkDial } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { createSeamTrace } from '../src/server/core/ports/run-graph.ts'
import { createBrowserVisitRecorder } from '../src/server/engine/live-browser-visit-recorder.ts'
import { createV9BrokerTransport, type V9EgressCtx } from '../src/server/engine/live-egress.ts'
import { LiveRoleDenialLedger } from '../src/server/engine/live-role-denial-ledger.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES } from '../src/server/run-safety-budgets.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { bindRecordedEvidence } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  ANY_UNIVERSE,
  OriginDispatchLedger,
  originDispatchLedgerOf,
} from '../src/server/verify/coding-prove/prove-origin-dispatch-ledger.ts'
import { roundQuiesceWindowOf } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { acceptWsUpgrade } from './helpers/quirk-kit/quirks-wire.ts'
import { proveHostTestPorts } from './helpers/prove-host-test-ports.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  balance,
  coupon,
  redeem,
  shapeSerialTwinRaceRun,
  type Hop,
} from './helpers/serial-twin-race-run.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const TENANT = 'acme'
const ROLES = { ada: 'admin', mia: 'member' } as const
type Who = keyof typeof ROLES
const secretOf = (who: Who): string => `uq_${who}_0123456789abcdef`

/** One copy of the app: `/api/audit` serves the admin only, `/api/items` answers every method, `/socket` upgrades. */
async function startCopy(t: TestContext) {
  const hits: string[] = []
  const { origin, server } = await listenDisposable(t, (req, res) => {
    req.resume()
    req.on('end', () => {
      hits.push(`${req.method} ${req.url}`)
      const admin = req.headers.authorization === `Bearer ${secretOf('ada')}`
      const status = req.url === '/api/audit' && !admin ? 403 : 200
      const out =
        status === 200 ? { entries: [{ at: 1, action: 'login' }] } : { error: 'forbidden' }
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(out))
    })
  })
  server.on('upgrade', (req, socket) => {
    hits.push(`UPGRADE ${req.url}`)
    acceptWsUpgrade(req, socket, null)
    t.after(() => socket.destroy())
  })
  return { origin, hits }
}

async function harness(t: TestContext) {
  const [live, a, b] = await Promise.all([startCopy(t), startCopy(t), startCopy(t)])
  const origin = live.origin
  const dialOf = (forkId: string, copy: { origin: string }): RuntimeForkDial => ({
    forkId,
    loopbackOrigin: copy.origin,
    canonicalOrigin: origin,
    s0Epoch: null,
    templateId: null,
  })
  const forkA = dialOf('fork-a', a)
  const forkB = dialOf('fork-b', b)
  const runId = `uq-${randomUUID()}`
  const personas = (Object.keys(ROLES) as Who[]).map((who): ResolvedPersona => ({
    id: `p-${who}`,
    handle: who,
    roleLabel: ROLES[who],
    tenantRef: TENANT,
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: secretOf(who),
    canaryMarkers: [],
  }))
  const grant = {
    origin,
    tier: 3,
    maxRpsPerOrigin: 1000,
    allowLocalLab: true,
    canRead: (o: string) => o === origin,
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    audit: () => {},
    personas: new Map(personas.map(p => [p.handle, p] as const)),
    scopePolicy: { mode: 'ephemeral_lab', targetOrigins: [origin], runId },
  } as unknown as Grant
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  t.after(() => broker.closeTransport())
  const factLog = new HostFactLog()
  const ledger = new LiveRoleDenialLedger({})
  const trace = createSeamTrace()
  let n = 0
  const nextId = (): string => `${runId}:x${(n += 1)}`
  const transport = createV9BrokerTransport({
    host: {
      runtime: liveHostRuntime,
      signal: new AbortController().signal,
      broker,
      storage: { checkBudgetExceeded: () => false, noteEndpointProbe: () => {}, event: () => {} },
      exchangeRecorder: { record: () => ({ id: nextId() }) },
      trace,
    },
    run: { id: runId, scopeRevision: 1 },
    assignmentId: 'a1',
    grant,
    secrets: [],
    metrics: { terminationReason: 'completed', probesSent: 0 },
    recordedExchanges: [],
    exchangeMeta: new Map(),
    disposableObjects: UNTRACKED_DISPOSABLE_OBJECTS,
    principalTiers: new Map(),
    deadlineMs: Date.now() + 60_000,
    breaker: new OriginBudgetBreaker(resolveHostTimeoutConfig()),
    factLog,
    liveRoleDenial: { ledger },
  } as unknown as V9EgressCtx)
  /** One `user.fetch` hop; resolves to the exchange id its fact is logged under. */
  const http = async (method: 'GET' | 'POST', forkDial?: RuntimeForkDial): Promise<string> => {
    const before = new Set(factLog.orderedExchanges().map(f => f.exchangeId))
    await transport({
      ...{ origin, method, path: '/api/items', headers: {}, principalId: 'ada' },
      hopCustody: 'isolated_prove',
      round: { kind: 'no_round', reason: 'test' },
      ...(forkDial ? { forkDial } : {}),
    })
    const universe = forkDial?.forkId ?? 'canonical'
    const landed = factLog.orderedExchanges().filter(f => !before.has(f.exchangeId))
    const own = landed.find(f => {
      const u = originDispatchLedgerOf(factLog).universesOf([f])
      return u.kind === 'only' && u.ids.has(universe) && f.method === method
    })
    assert.ok(own, `the ${universe} ${method} hop is a dispatched host fact`)
    return own.exchangeId
  }
  const persistedForks: (string | undefined)[] = []
  const recorder = createBrowserVisitRecorder({
    chargeUnrecorded: () => undefined,
    grant,
    factLog,
    liveRoleDenial: { ledger },
    count: name => trace.count(name),
    persist: (_x, forkId) => {
      persistedForks.push(forkId)
      return nextId()
    },
  })
  /** One page hop through the real wire tap. */
  const page = async (
    who: Who,
    method: 'GET' | 'POST',
    path: string,
    forkDial?: RuntimeForkDial,
  ): Promise<void> => {
    await interceptBrowserRequest(
      {
        request: () => ({
          url: () => `${origin}${path}`,
          method: () => method,
          headers: () => ({ accept: 'application/json' }),
          postData: () => (method === 'POST' ? '{}' : null),
          resourceType: () => 'fetch',
          isNavigationRequest: () => false,
          frame: () => ({ parentFrame: () => null }),
        }),
        abort: async code => assert.fail(`page hop aborted: ${code ?? 'aborted'}`),
        fulfill: async () => undefined,
      },
      { route: async () => undefined },
      { classify: classifyBrowserHttpRequest, resolvePersona: resolvePersonaForBrowserRequest },
      {
        ...{ broker, grant, tier: 3, allowLocalLab: true, assetScope: undefined },
        ...{ pageOrigin: origin, persona: who, quiesceOf: HOP_LEASE_ONLY },
        brokerScope: { session: `r1-${who}`, runId, ...(forkDial ? { forkDial } : {}) },
        requestGuard: { kind: 'unguarded' },
        secrets: [],
        timeoutMs: 4_000,
        signal: AbortSignal.timeout(4_000),
        xhrBodyBudget: { chars: 0 },
        onDenied: () => undefined,
        onRecord: (_rec, ev, raw) => {
          if (ev.exchange && !ev.assetHydration) recorder.record(ev.exchange, raw)
        },
      },
    )
  }
  const hold = () =>
    broker.acquireQuiesceHold({ runId, assignmentId: 'holder', origin }, null, 'exclusive_burst')
  return {
    ...{ live, a, b, origin, forkA, forkB, runId, broker, grant, factLog, ledger, trace },
    ...{ http, page, hold, persistedForks, recorder },
  }
}

type Harness = Awaited<ReturnType<typeof harness>>

/** The round window of `ids` through the prove host's own mint, with the counters it bumped. */
function windowOf(log: HostFactLog, origin: string, ids: readonly string[]) {
  const counters: string[] = []
  const exchanges = ids.map(exchangeId => {
    const { method, seq, pathAndQuery: path } = log.getExchange(exchangeId)!
    return { exchangeId, method, origin, path, seq }
  }) as unknown as RecordedProveExchange[]
  const recording = bindRecordedEvidence(log, async () =>
    assert.fail('no live send in this window'),
  )
  const core = buildProveHostCore({
    ...proveHostTestPorts({ kind: 'recorded', factLog: log, recordedIds: new Set(ids) }),
    runId: 'uq-window',
    targetOrigin: origin,
    personas: [],
    send: recording.send,
    onCounter: name => counters.push(name),
  })
  const w = roundQuiesceWindowOf(
    core,
    { exchanges, session: 'r1' },
    exchanges,
    'write',
    'tenancy',
    [],
  )
  if (w.kind !== 'run_window' || w.proof.kind !== 'broker_origin_quiesced')
    throw new Error(`no minted window: ${JSON.stringify(w)}`)
  return {
    proof: w.proof,
    isolated: counters.includes('coding_prove.quiesce.fork_universe_isolated'),
  }
}

const foreignIn = (h: Harness, ids: readonly string[]): number =>
  windowOf(h.factLog, h.origin, ids).proof.foreignMutationsInWindow

describe('fork hops under an active canonical exclusive hold', () => {
  it('two forks mutate over HTTP and pages at once without waiting it out; a live write waits', async t => {
    const h = await harness(t)
    const token = await h.hold()
    // Nothing releases the hold here, so a fork hop queued behind it could only land by revoking it.
    await Promise.all([
      h.http('POST', h.forkA),
      h.http('POST', h.forkB),
      h.page('ada', 'POST', '/api/items', h.forkA),
      h.page('ada', 'POST', '/api/items', h.forkB),
    ])
    assert.equal(h.broker.snapshotQuiesceLease(h.runId, token).holdsExclusive, true)
    assert.deepEqual([h.a.hits.length, h.b.hits.length, h.live.hits.length], [2, 2, 0])

    let landed = false
    const parked = h.http('POST').then(() => (landed = true))
    await new Promise<void>(resolve => setTimeout(resolve, 50))
    assert.equal(landed, false, 'the live write waits out the live hold')
    const closed = h.broker.releaseQuiesceLease(h.runId, token)
    assert.equal(closed.foreignMutationsInWindow, 0, 'no fork write entered the live lane')
    assert.equal(closed.uncertainEpoch, false)
    await parked
    assert.equal(h.live.hits.length, 1)
  })

  it('a fork WebSocket upgrade is admitted beside the canonical hold', async t => {
    const h = await harness(t)
    const token = await h.hold()
    const res = await h.broker.probeWebsocket(
      {
        ...{ origin: h.origin, pathAndQuery: '/socket', originHeader: h.origin },
        ...{ sendMessages: [], maxFrames: 1, maxBytes: 1_024, timeoutMs: 300, secrets: [] },
        custody: {
          ...{ kind: 'run', runId: h.runId, roundId: null, lane: null },
          ...{ assignmentId: null, allowSessionDestructive: false, forkDial: h.forkA },
        },
      },
      h.grant,
      AbortSignal.timeout(3_000),
    )
    assert.equal(res.upgradeStatus, 101)
    assert.deepEqual([h.a.hits, h.live.hits], [['UPGRADE /socket'], []])
    h.broker.releaseQuiesceLease(h.runId, token)
  })

  it('same fork: a hop still waits behind a foreign hold on that fork lane', async () => {
    const quiesce = new BrokerOriginQuiesce(liveHostRuntime)
    const origin = 'http://127.0.0.1:4100'
    const dial = (forkId: string, port: number): RuntimeForkDial => ({
      forkId,
      loopbackOrigin: `http://127.0.0.1:${port}`,
      canonicalOrigin: origin,
      s0Epoch: null,
      templateId: null,
    })
    const own = dial('fork-a', 4101)
    const token = await quiesce.acquireLease({
      ...{ runKey: 'r', origin: own.loopbackOrigin, workerId: 'w1', signal: null },
    })
    const enter = (forkDial: RuntimeForkDial | null) =>
      quiesce.enterHop({
        ...{ runKey: 'r', origin, workerId: 'w2', leaseToken: null, forkDial },
        ...{ mutating: true, signal: AbortSignal.timeout(100) },
      })
    await assert.rejects(enter(own), /aborted/)
    for (const other of [dial('fork-b', 4102), null]) (await enter(other)).release()
    quiesce.releaseLease('r', token)
    quiesce.disposeRun('r')
  })
})

describe('proof windows read only their own universe', () => {
  it('sibling-fork and live mutations never count in a fork window, nor fork ones in a live window', async t => {
    const h = await harness(t)
    const [forkAnchor, liveAnchor] = [await h.http('POST', h.forkA), await h.http('POST')]
    await Promise.all([h.http('POST', h.forkB), h.page('ada', 'POST', '/api/items', h.forkB)])
    const [forkEnd, liveEnd] = [await h.http('GET', h.forkA), await h.http('GET')]
    const fork = windowOf(h.factLog, h.origin, [forkAnchor, forkEnd])
    assert.equal(fork.proof.foreignMutationsInWindow, 0)
    assert.equal(fork.proof.ownMutatingExchanges, 1)
    assert.equal(fork.isolated, true)
    const live = windowOf(h.factLog, h.origin, [liveAnchor, liveEnd])
    assert.equal(live.proof.foreignMutationsInWindow, 0)
    assert.equal(live.isolated, false)
  })

  it('a same-fork write, over HTTP or a page, still fails the fork window closed', async t => {
    const h = await harness(t)
    const anchor = await h.http('POST', h.forkA)
    await h.http('POST', h.forkA)
    await h.page('ada', 'POST', '/api/items', h.forkA)
    assert.equal(foreignIn(h, [anchor, await h.http('GET', h.forkA)]), 2)
  })

  it('a write no dispatch attests a universe for counts in every window', async t => {
    const h = await harness(t)
    const [forkAnchor, liveAnchor] = [await h.http('POST', h.forkA), await h.http('POST')]
    h.factLog.recordExchange({
      ...{ exchangeId: 'unstamped', method: 'POST', origin: h.origin },
      ...{ pathAndQuery: '/api/items', status: 200 },
    })
    const [forkEnd, liveEnd] = [await h.http('GET', h.forkA), await h.http('GET')]
    assert.equal(foreignIn(h, [forkAnchor, forkEnd]), 1)
    assert.equal(foreignIn(h, [liveAnchor, liveEnd]), 1)
  })

  it('an in-flight write counts only in its own universe, and a window across universes reads both', async t => {
    const h = await harness(t)
    const [forkAnchor, liveAnchor] = [await h.http('POST', h.forkA), await h.http('POST')]
    const dispatches = originDispatchLedgerOf(h.factLog)
    dispatches.dispatch(h.origin, 'POST', egressUniverseOf(h.forkB)).admitted()
    dispatches.dispatch(h.origin, 'POST', egressUniverseOf(null)).admitted()
    const [forkEnd, liveEnd] = [await h.http('GET', h.forkA), await h.http('GET')]
    assert.equal(foreignIn(h, [forkAnchor, forkEnd]), 0)
    assert.equal(foreignIn(h, [liveAnchor, liveEnd]), 1)
    assert.equal(foreignIn(h, [forkAnchor, liveAnchor, forkEnd, liveEnd]), 1)
  })

  it('an evicted abandoned span taints only its own universe', () => {
    const ledger = new OriginDispatchLedger()
    const [origin, fork] = ['http://127.0.0.1:4100', egressUniverseOf({ forkId: 'fork-a' })]
    for (let i = 0; i <= ORIGIN_DISPATCH_ABANDONED_MAX_ENTRIES; i += 1) {
      const d = ledger.dispatch(origin, 'POST', fork)
      d.admitted()
      d.settle()
    }
    const overflowed = (ids: readonly string[] | null) =>
      ledger.unrecordedInWindow(
        { anchorSeq: 0, endSeq: 5 },
        ids ? { kind: 'only', ids: new Set(ids) } : ANY_UNIVERSE,
      ).abandonedOverflowed
    assert.deepEqual(
      [overflowed(['fork-a']), overflowed(['canonical']), overflowed(['fork-b']), overflowed(null)],
      [true, false, false, true],
    )
  })

  it('a race on one fork ignores a sibling-fork write and vetoes a same-fork one', () => {
    const race = (writeFork: string) => {
      const topUp: Hop = {
        ...{ method: 'POST', path: '/wallets/coupon-par/topup', status: 200, body: { ok: true } },
        ...{ at: 400, foreign: true, fork: writeFork },
      }
      const round: Hop[] = [
        coupon(100, 'h-par'),
        balance('coupon-par', 0, 200, 'beforeRead'),
        ...[0, 1, 2].map(i => redeem(300 + i, true, 'parallel')),
        balance('coupon-par', 20, 500, 'afterRead'),
        coupon(600, 'h-ser'),
        balance('coupon-ser', 0, 700, 'beforeRead'),
        ...[0, 1, 2].map(i => redeem(800 + i * 20, i === 0, 'serial')),
        balance('coupon-ser', 10, 900, 'afterRead'),
      ]
      const own = round.map((hop): Hop => ({ ...hop, fork: 'fork-a' }))
      return JSON.stringify(shapeSerialTwinRaceRun([...own.slice(0, 5), topUp, ...own.slice(5)]))
    }
    const quiet = race('fork-b')
    assert.match(quiet, /"kind":"shaped"/)
    assert.notEqual(quiet, race('fork-a'), 'the same-fork write reaches the readback veto')
  })
})

describe('page hops and the role-denial ledgers', () => {
  it('a fork page never records into the canonical ledger; a live page does', async t => {
    const h = await harness(t)
    await h.page('ada', 'GET', '/api/audit', h.forkA)
    await h.page('mia', 'GET', '/api/audit', h.forkA)
    assert.deepEqual([h.a.hits.length, h.live.hits.length], [2, 0])
    assert.equal(h.trace.get('rbac.live_denial_ledger.fork_excluded'), 2)
    assert.equal(h.ledger.pairs().length, 0)
    const seen = h.ledger.sameOriginExchanges(h.origin)
    assert.ok(seen.kind === 'complete', 'an excluded fork page cuts no canonical transcript')
    assert.equal(seen.exchanges.length, 0)

    // A fork-made grant plus a live refusal is no pair; the live grant completes one.
    await h.page('mia', 'GET', '/api/audit')
    assert.equal(h.ledger.pairs().length, 0)
    await h.page('ada', 'GET', '/api/audit')
    assert.ok(h.ledger.pairs().length > 0, 'the live pair is still recorded')
    assert.deepEqual(h.persistedForks, ['fork-a', 'fork-a', 'canonical', 'canonical'])
    assert.equal(h.recorder.dropped, 0)
  })

  it("a fork page feeds its own fork's open ledger alone", async t => {
    const h = await harness(t)
    const own = h.ledger.forks.open('fork-a')
    const sibling = h.ledger.forks.open('fork-b')
    await h.page('ada', 'GET', '/api/audit', h.forkA)
    await h.page('mia', 'GET', '/api/audit', h.forkA)
    assert.ok(own.pairs().length > 0)
    assert.deepEqual([sibling.pairs().length, h.ledger.pairs().length], [0, 0])
  })

  it('a visit no wire tap attested a universe for is dropped and cuts the canonical transcript', async t => {
    const h = await harness(t)
    const x = {
      ...{ origin: h.origin, method: 'GET', pathAndQuery: '/api/audit', personaHandle: null },
      ...{ status: 200, reqHeaders: {}, reqBody: null, respHeaders: {}, body: '{}', durationMs: 1 },
    } as unknown as BrokerExchangeResult
    h.recorder.record(x, null)
    assert.equal(h.recorder.dropped, 1)
    assert.deepEqual(h.persistedForks, [undefined])
    assert.equal(h.ledger.sameOriginExchanges(h.origin).kind, 'truncated')
  })
})
