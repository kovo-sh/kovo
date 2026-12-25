/**
 * `kovo.hop` causal host order (<1s, $0): `appendChainHop` orders hops by the round's host send / done stamps
 * (`strictlyBeforeByHostOrder`), never by completion `seq`. A hop sent while the previous hop was still in flight (an
 * overlapping / straddling send, or concurrent completions landing out of order) cannot pass as causal precedence even
 * when its completion `seq` is higher; an exchange the round's host never stamped fails closed.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  appendChainHop,
  declareRoundChain,
} from '../src/server/verify/coding-prove/prove-chain-ledger.ts'
import {
  newRoundOrderClock,
  recordHostOrder,
} from '../src/server/verify/coding-prove/prove-host-order.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import type { RoundState } from '../src/server/verify/coding-prove/prove-round-state.ts'
import { ProveSandboxApiMisuseError } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'

interface FakeHop {
  readonly id: string
  /** Completion order (the fact-log stamp the old precedence check compared). */
  readonly seq: number
  /** Round host send / done ticks; `null` = never dispatched by this round's host (unstamped). */
  readonly order: { readonly sent: number; readonly done: number } | null
}

function exchangeOf(h: FakeHop): RecordedProveExchange {
  return {
    exchangeId: h.id,
    seq: h.seq,
    origin: 'http://127.0.0.1:4310',
    method: 'GET',
    path: `/${h.id}`,
    pathAndQuery: `/${h.id}`,
    query: {},
    rawRequestUrl: `/${h.id}`,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'alice',
    actorTenant: 'tenant-a',
    actorRole: 'member',
    credentialFingerprint: null,
    usedHandles: [],
  }
}

/** A declared-chain round over `hops` (only the fields `kovo.chain` / `kovo.hop` read). */
function roundOf(hops: readonly FakeHop[]): RoundState {
  const state = {
    hostClock: newRoundOrderClock(),
    chain: { kind: 'undeclared' },
    exchanges: hops.map(exchangeOf),
  } as unknown as RoundState
  for (const h of hops) if (h.order) recordHostOrder(state, h.id, h.order.sent, h.order.done)
  declareRoundChain(state, [], () => {})
  return state
}

const refusedAsMisuse = (fn: () => unknown, problem: RegExp) =>
  assert.throws(
    fn,
    (err: unknown) => err instanceof ProveSandboxApiMisuseError && problem.test(err.message),
  )

describe('kovo.hop orders hops by causal host order', () => {
  it('admits a hop sent after the previous hop completed', () => {
    const state = roundOf([
      { id: 'issue', seq: 1, order: { sent: 1, done: 2 } },
      { id: 'redeem', seq: 2, order: { sent: 3, done: 4 } },
    ])
    assert.deepEqual(appendChainHop(state, 'issue'), { step: 0, edges: 0 })
    assert.deepEqual(appendChainHop(state, { exchangeId: 'redeem' }), { step: 1, edges: 0 })
    assert.equal(state.chain.kind === 'declared' ? state.chain.hops.length : -1, 2)
  })

  it('refuses a straddling hop: sent while the previous hop was in flight, though its completion seq is higher', () => {
    // issue: sent 1 .. done 3; redeem: sent 2 .. done 4 (seq 1 < 2, yet redeem could not consume issue's response).
    const state = roundOf([
      { id: 'issue', seq: 1, order: { sent: 1, done: 3 } },
      { id: 'redeem', seq: 2, order: { sent: 2, done: 4 } },
    ])
    appendChainHop(state, 'issue')
    refusedAsMisuse(
      () => appendChainHop(state, 'redeem'),
      /before the previous hop issue completed/,
    )
  })

  it('refuses concurrent completions in either hop order (an inner span landing first is no precedence)', () => {
    // outer: sent 1 .. done 4; inner: sent 2 .. done 3 (inner completes first: seq 1, outer seq 2).
    const hops: FakeHop[] = [
      { id: 'outer', seq: 2, order: { sent: 1, done: 4 } },
      { id: 'inner', seq: 1, order: { sent: 2, done: 3 } },
    ]
    const innerFirst = roundOf(hops)
    appendChainHop(innerFirst, 'inner')
    refusedAsMisuse(() => appendChainHop(innerFirst, 'outer'), /before the previous hop inner/)
    const outerFirst = roundOf(hops)
    appendChainHop(outerFirst, 'outer')
    refusedAsMisuse(() => appendChainHop(outerFirst, 'inner'), /before the previous hop outer/)
  })

  it('fails closed on an exchange the round host never stamped (no span to order)', () => {
    const state = roundOf([
      { id: 'issue', seq: 1, order: { sent: 1, done: 2 } },
      { id: 'foreign', seq: 2, order: null },
    ])
    refusedAsMisuse(() => appendChainHop(state, 'foreign'), /no host send \/ done span/)
    appendChainHop(state, 'issue')
    refusedAsMisuse(() => appendChainHop(state, 'foreign'), /no host send \/ done span/)
  })
})
