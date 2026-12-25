/**
 * Sub-round host-order and `seq` continuity (Rung-1, no I/O): both sub-round modes (`withHostSendScope`, `postVerdictSubRound`)
 * commit through the real `commitRoundExchange` on the parent's one causal clock, so a joined hop keeps its stamps, no
 * two hops share a `seq` or minted id, a jar rotation in the sub-round reaches the round's subscribers, and a cleanup hop
 * never lands in the settled transcript.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { postVerdictSubRound } from '../src/server/verify/coding-prove/choreography/spine.ts'
import { withHostSendScope } from '../src/server/verify/coding-prove/choreography/host-send-scope.ts'
import { newProveRoundBindings } from '../src/server/verify/coding-prove/prove-explicit-bindings.ts'
import {
  nextHostTick,
  roundHostClockSpan,
  roundHostNsSpan,
  roundHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  commitRoundExchange,
  onRoundJarRotated,
} from '../src/server/verify/coding-prove/prove-round-exchange-ledger.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import { attestedPersonas, testProveHostCore } from './helpers/prove-host-test-ports.ts'

const SHARED = 'coding_prove.host_clock.sub_round_shared'
const ORIGIN = 'http://app-a.test'
const core = testProveHostCore({
  runId: 'run-sub-round',
  targetOrigin: ORIGIN,
  personas: attestedPersonas([
    { id: 'alice', tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} },
  ]),
})

const round = (): RoundState =>
  ({
    ...newRoundExecLedgers(),
    exchanges: [],
    canaries: [],
    bindings: newProveRoundBindings({}),
    session: 'r1:1',
    seq: 0,
  }) as unknown as RoundState

/** One hop through the real round commit, stamped on `state`'s clock like a live dispatch. */
function hop(state: RoundState, responseHeaders: Record<string, string> = {}): string {
  const sentOrder = nextHostTick(state)
  const doneOrder = nextHostTick(state)
  return commitRoundExchange(core, state, {
    channel: 'http',
    ...{ recorderExchangeId: null, persona: 'alice', usedHandles: new Set<string>() },
    ...{ status: 200, roleTag: null, sentOrder, doneOrder },
    build: stamp => ({ ...stamp, origin: ORIGIN, responseHeaders }) as RecordedProveExchange,
  }).exchangeId
}

const ids = (state: RoundState) => state.exchanges.map(e => e.exchangeId)
const seqs = (state: RoundState) => state.exchanges.map(e => e.seq)

test('an isolated sub-round hop joins the parent stamped, strictly after every earlier parent hop', async () => {
  const parent = round()
  const counters: string[] = []
  const first = hop(parent)
  let inner = ''
  await withHostSendScope(
    parent,
    parent.exchanges,
    n => void counters.push(n),
    async sub => {
      assert.deepEqual(roundHostOrder(sub, first), { sentOrder: 1, doneOrder: 2 })
      inner = hop(sub)
    },
  )
  const last = hop(parent)
  assert.deepEqual(ids(parent), [first, inner, last])
  assert.deepEqual(seqs(parent), [1, 2, 3])
  assert.equal(new Set(ids(parent)).size, 3)
  assert.deepEqual(roundHostOrder(parent, inner), { sentOrder: 3, doneOrder: 4 })
  assert.deepEqual(roundHostOrder(parent, last), { sentOrder: 5, doneOrder: 6 })
  assert.notEqual(roundHostClockSpan(parent, inner), null)
  assert.notEqual(roundHostNsSpan(parent, inner), null)
  assert.deepEqual(counters, [SHARED])
})

test('a post-verdict hop shares clock and seq but never lands in the settled transcript', () => {
  const parent = round()
  const counters: string[] = []
  const settled = hop(parent)
  const sub = postVerdictSubRound(parent, n => void counters.push(n))
  const cleanup = hop(sub)
  assert.deepEqual(ids(parent), [settled])
  assert.deepEqual(ids(sub), [settled, cleanup])
  assert.equal(parent.seq, 2)
  assert.deepEqual(roundHostOrder(parent, cleanup), { sentOrder: 3, doneOrder: 4 })
  assert.equal(sub.bindings, parent.bindings)
  assert.equal(sub.browserAttestations, parent.browserAttestations)
  assert.deepEqual(counters, [SHARED])
})

test('a jar rotated by a sub-round hop reaches the round subscribers until they unsubscribe', async () => {
  const parent = round()
  const rotated: string[] = []
  const stop = onRoundJarRotated(parent, origin => void rotated.push(origin))
  const rotateInSub = () =>
    withHostSendScope(
      parent,
      [],
      () => {},
      async sub => void hop(sub, { 'Set-Cookie': 'sid=x' }),
    )
  await rotateInSub()
  assert.deepEqual(rotated, [ORIGIN])
  stop()
  await rotateInSub()
  assert.deepEqual(rotated, [ORIGIN])
})

test('two rounds never share a clock: an exchange of another round stays unstamped', () => {
  const a = round()
  const id = hop(a)
  assert.deepEqual(roundHostOrder(round(), id), { sentOrder: null, doneOrder: null })
})
