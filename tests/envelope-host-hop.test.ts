/**
 * The host plane of a committed hop (Rung-1, no I/O): every channel goes through the real `commitRoundExchange`, the
 * plane survives each copy the host makes of an exchange and never leaks past the host, Chromium's own hop is never
 * given a host tick, and a hop the run fact log does not hold still fails the causal run ledger closed.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { Script } from 'node:vm'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { RuntimeJarSnapshotHandle } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  exchangeHostSpanOf,
  recordExchangeHostSpan,
} from '../src/server/verify/coding-prove/prove-cross-site-round-records.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import { hostHopOf } from '../src/server/verify/coding-prove/prove-host-hop.ts'
import { nextHostTick, roundHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { proveCausalRunLedger } from '../src/server/verify/coding-prove/prove-prior-run-grants.ts'
import { ProveRoundClock } from '../src/server/verify/coding-prove/prove-realm-microtasks.ts'
import { retagRecordedExchange } from '../src/server/verify/coding-prove/prove-recorded-wire-body.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { commitRoundExchange } from '../src/server/verify/coding-prove/prove-round-exchange-ledger.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { buildProveSandboxGlobals } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import {
  captureScriptCall,
  scriptFrameOf,
  stampScriptCall,
} from '../src/server/verify/coding-prove/unsat-callsite-table.ts'
import { INERT_PROVE_SCRIPT_GLOBALS } from './helpers/inert-prove-script-globals.ts'
import { attestedPersonas, testProveHostCore } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://app-a.test'
const COMMITTED = 'coding_prove.host_hop.committed'
const counters: string[] = []
const core = testProveHostCore({
  runId: 'run-host-hop',
  targetOrigin: ORIGIN,
  personas: attestedPersonas([
    { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  ]),
  onCounter: n => void counters.push(n),
})

const canary = (handle: string) => ({ handle, kind: 'victimCanary' })
const round = (...canaries: object[]): RoundState =>
  ({
    ...newRoundExecLedgers(),
    exchanges: [],
    canaries,
    bindings: newProveRoundBindings({}),
    session: 'r1:1',
    seq: 0,
  }) as unknown as RoundState

type Channel = 'http' | 'page' | 'ws' | 'handshake' | 'cdp_observed'

/** One hop on `channel` through the real commit; a `ws` hop is an accepted (`101`) conversation. */
function commit(state: RoundState, channel: Channel, method = 'GET', handles: string[] = []) {
  const build = (stamp: { exchangeId: string; seq: number }) =>
    ({
      ...stamp,
      origin: ORIGIN,
      method,
      path: '/api/items',
      status: channel === 'ws' ? 101 : 200,
      responseHeaders: {},
      responseBody: '{}',
    }) as RecordedProveExchange
  const keptText = 'can_be_sent' as const
  if (channel === 'cdp_observed')
    return commitRoundExchange(core, state, { channel, build, keptText })
  const order = { sentOrder: nextHostTick(state), doneOrder: nextHostTick(state) }
  if (channel === 'handshake') return commitRoundExchange(core, state, { channel, build, ...order })
  const sender = { persona: 'alice', usedHandles: new Set(handles), roleTag: null }
  return channel === 'ws'
    ? commitRoundExchange(core, state, {
        ...{ channel, build, ...order, ...sender },
        ...{ exchangeId: 'ws-1', acceptance: { kind: 'ws_conversation' as const } },
      })
    : commitRoundExchange(core, state, {
        ...{ channel, build, keptText, ...order, ...sender },
        ...{ recorderExchangeId: null, status: 200 },
      })
}

test('all five channels commit one host plane; only the CDP hop is unstamped', () => {
  counters.length = 0
  const state = round()
  for (const channel of ['http', 'page', 'ws', 'handshake'] as const) {
    const ex = commit(state, channel)
    const { sentOrder, doneOrder } = roundHostOrder(state, ex.exchangeId)
    assert.ok(sentOrder !== null && doneOrder !== null, channel)
    assert.deepEqual(hostHopOf(ex)?.span, { kind: 'stamped', sentOrder, doneOrder })
  }
  const tick = state.hostClock.tick
  const cdp = commit(state, 'cdp_observed', 'POST')
  assert.deepEqual(hostHopOf(cdp)?.span, { kind: 'unstamped', reason: 'cdp_observed' })
  assert.deepEqual(roundHostOrder(state, cdp.exchangeId), { sentOrder: null, doneOrder: null })
  assert.equal(state.hostClock.tick, tick, 'no close-time tick is minted for it')
  assert.equal(state.exchanges.length, 5)
  assert.equal(counters.filter(n => n === COMMITTED).length, 5)
})

test('an accepted WebSocket conversation (101) keeps its owner canary attribution', () => {
  const state = round(canary('h1'))
  const ex = commit(state, 'ws', 'WS', ['h1'])
  assert.equal(state.canaries[0]?.mintedInExchangeId, ex.exchangeId)
})

test('every copy of a hop keeps its call span and call site; both are write-once', () => {
  const ex = commit(round(), 'http')
  assert.equal(exchangeHostSpanOf(ex), null)
  assert.deepEqual(scriptFrameOf(ex), { kind: 'unstamped' })
  const spread = { ...ex, responseBody: 'masked' }
  const bound = retagRecordedExchange(ex, 'probe')
  // Stamped after the copies were taken: they share the one plane of the hop.
  recordExchangeHostSpan(ex, { sent: 1, done: 9 })
  recordExchangeHostSpan(bound, { sent: 4, done: 5 })
  const entry = () => stampScriptCall(ex, captureScriptCall(entry, 'none.js', 'kovo.http'))
  entry()
  stampScriptCall(ex, captureScriptCall(entry, 'none.js', 'kovo.sync'))
  for (const copy of [ex, spread, bound, retagRecordedExchange(bound)]) {
    assert.deepEqual(exchangeHostSpanOf(copy), { sent: 1, done: 9 })
    assert.deepEqual(scriptFrameOf(copy), { kind: 'unattributed_frame', callee: 'kovo.http' })
  }
})

test('every copy of a hop keeps the jar snapshot it presented, write-once; a rebuilt hop has none', () => {
  const state = round()
  const ex = commit(state, 'http')
  assert.equal(hostHopOf(ex)?.jarSnapshot, null)
  const [first, later] = [{}, {}] as RuntimeJarSnapshotHandle[]
  const bound = retagRecordedExchange({ ...ex, responseBody: 'masked' }, 'beforeRead')
  hostHopOf(ex)?.stampJarSnapshot(first!)
  hostHopOf(bound)?.stampJarSnapshot(later!)
  for (const copy of [ex, bound]) assert.equal(hostHopOf(copy)?.jarSnapshot, first)
  const replay = commitRoundExchange(core, state, {
    channel: 'cdp_observed',
    keptText: 'can_be_sent',
    build: stamp => ({ ...bound, ...stamp }),
  })
  assert.equal(hostHopOf(replay)?.jarSnapshot, null)
})

test('a rebuilt hop never inherits the plane of the exchange it was copied from', () => {
  const state = round()
  const first = commit(state, 'http')
  recordExchangeHostSpan(first, { sent: 1, done: 2 })
  const replay = commitRoundExchange(core, state, {
    channel: 'cdp_observed',
    keptText: 'can_be_sent',
    build: stamp => ({ ...first, ...stamp }),
  })
  assert.equal(exchangeHostSpanOf(replay), null)
  assert.equal(hostHopOf(replay)?.span.kind, 'unstamped')
  assert.equal(hostHopOf(first)?.span.kind, 'stamped')
})

test('a stamp on an exchange no commit recorded throws instead of being lost', () => {
  const loose = { exchangeId: 'x' } as RecordedProveExchange
  assert.throws(() => recordExchangeHostSpan(loose, { sent: 1, done: 2 }), /no round commit/)
  assert.equal(exchangeHostSpanOf(loose), null)
})

test('the plane never reaches keys, JSON, a clone, a symbol walk or the script realm', () => {
  const ex = commit(round(), 'http')
  const SENTINEL = 'sentinel-callsite.js'
  const entry = () => stampScriptCall(ex, captureScriptCall(entry, SENTINEL, 'kovo.http'))
  entry()
  assert.ok(Object.keys(ex).every(k => !/host|hop/i.test(k)))
  assert.ok(!JSON.stringify(ex).includes(SENTINEL))
  assert.equal(Object.getOwnPropertySymbols(structuredClone(ex)).length, 0)
  const [sym, ...more] = Object.getOwnPropertySymbols(ex)
  assert.equal(more.length, 0)
  const plane = (ex as unknown as Record<symbol, object>)[sym!]!
  assert.deepEqual(Reflect.ownKeys(plane), [], '#private fields own no key')
  const realm = buildProveSandboxGlobals(
    { ex },
    {},
    new ProveRoundClock(liveHostRuntime),
    INERT_PROVE_SCRIPT_GLOBALS,
  )
  const seen = new Script(
    '[Object.getOwnPropertySymbols(kovo.ex).length, kovo.ex.exchangeId].join()',
  ).runInContext(realm)
  assert.equal(seen, `0,${ex.exchangeId}`)
})

test('a non-read handshake or CDP hop still fails the causal run ledger closed', () => {
  const dir = {
    personaInfoOf: () => ({ tenant: 't-a', role: 'member' }),
    onCounter: () => undefined,
  }
  const settle = (state: RoundState, logged: readonly RecordedProveExchange[]) => {
    const factLog = new HostFactLog()
    for (const ex of logged)
      factLog.recordExchange({
        ...{ exchangeId: ex.exchangeId, method: ex.method, origin: ORIGIN, actor: 'alice' },
        ...{ pathAndQuery: ex.path, status: ex.status },
      })
    const ledger = state.exchanges.map(e => ({
      ...{ exchangeId: e.exchangeId, seq: e.seq, method: e.method },
    }))
    const recordedIds = new Set(logged.map(e => e.exchangeId))
    const evidence = { kind: 'recorded', factLog, recordedIds } as const
    return proveCausalRunLedger(evidence, state.exchanges, ledger, dir)
  }
  const clean = round()
  assert.equal(settle(clean, [commit(clean, 'http', 'POST')]).kind, 'run_window')
  for (const channel of ['handshake', 'cdp_observed'] as const) {
    const state = round()
    const logged = commit(state, 'http', 'POST')
    const { exchangeId } = commit(state, channel, 'POST')
    assert.deepEqual(settle(state, [logged]), { kind: 'round_unstamped', exchangeId }, channel)
  }
})
