/**
 * Rung-1 (<5s, $0) contract of a chain's ablation control (`prove-wire-chain.ts` via the production dispatch): once the
 * script is over, the last request is sent again with an unrelated value in place of the handed-on one, answered strictly
 * before the request itself is; the decoy keeps the value's length and alphabet, differs at every position, and leaves every
 * other request leaf byte-identical; its fact stamp is the kernel's ablation-control arm.
 */
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { BrokerThrottled } from '../src/server/boundary/transport/broker-types.ts'
import {
  OriginQuiesceBarrierRegistry,
  type OriginQuiesceBarrier,
} from '../src/server/boundary/transport/origin-quiesce-barrier.ts'
import type { RuntimeHttpRequest } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { isCtrlArm } from '../src/server/kernel/receipts/composite-receipt-1.ts'
import type { ProveExchangeStamper } from '../src/server/verify/coding-prove/prove-exchange-custody.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { armQuietWindowAtRoundOpen } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import { roundHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import type { ProveHttpRequest } from '../src/server/verify/coding-prove/prove-sandbox-api.ts'
import { settleRoundChain } from '../src/server/verify/coding-prove/prove-wire-chain.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'
import { consume, handed } from './helpers/wire-chain.ts'
import { valueOf } from './helpers/result-arms.ts'

const ORIGIN = 'http://127.0.0.1:4311'
/** Target-produced chain value (lowercase hex): the loopback target issues it on `/issue`. */
const ISSUED = 'c0ffee5a1d9e4b7f8a6c3e2d1b0a9f8e'
const HEX = '0123456789abcdef'

interface SendCall {
  readonly persona: string
  readonly req: RuntimeHttpRequest
  readonly custody: ProveExchangeStamper | undefined
  readonly startedAt: number
  finishedAt: number
}

/**
 * `barrier` binds the round's origin quiesce port to a real run barrier: the fake transport then validates every
 * hop's lease token on it exactly as the broker's `enterHop` does (`unknown_lease` for a released token), and
 * `throttle` may defer a send pre-wire (`BrokerThrottled`) before it reaches the target.
 */
function harness(
  wire: {
    readonly barrier: OriginQuiesceBarrier
    readonly throttle: (req: RuntimeHttpRequest) => boolean
  } | null = null,
  isCut: (req: RuntimeHttpRequest) => boolean = () => false,
) {
  const calls: SendCall[] = []
  const counters = new Map<string, number>()
  let clock = 0
  const core = buildProveHostCore({
    ...proveHostTestPorts(),
    ...(wire ? { originQuiesce: barrierQuiescePort(wire.barrier, 'prover') } : {}),
    runId: 'run-chain-ablation',
    targetOrigin: ORIGIN,
    send: async (persona, req, _signal, custody) => {
      if (wire && req.leaseToken !== undefined) valueOf(wire.barrier.snapshotLease(req.leaseToken))
      if (wire?.throttle(req)) throw new BrokerThrottled(ORIGIN, 1, 'test cooldown')
      if (isCut(req)) throw Object.assign(new Error('socket hang up'), { code: 'ECONNRESET' })
      const call: SendCall = { persona, req, custody, startedAt: ++clock, finishedAt: 0 }
      calls.push(call)
      // A slow answer: the next send must still wait for it.
      await new Promise(resolve => setTimeout(resolve, 15))
      call.finishedAt = ++clock
      const path = new URL(req.url).pathname
      const body = path === '/issue' ? JSON.stringify({ token: ISSUED }) : '{"ok":true}'
      return { status: 200, headers: { 'content-type': 'application/json' }, body }
    },
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'member', authenticated: true, routingHeaders: {} },
    ]),
    onCounter: (name, delta = 1) => counters.set(name, (counters.get(name) ?? 0) + delta),
  })
  const { state } = openRoundSandbox(
    core,
    1,
    1,
    { args: {} },
    new Set(),
    new Map(),
    [],
    PROOF_ROUND_IO,
    null,
  )
  // An `origin_subspan` round (every hop holds the origin exclusively and yields it across throttle sleeps).
  if (wire) armQuietWindowAtRoundOpen(core, state, 'query_differential')
  const mint = roundMintApi(core, state, new Set(), undefined)
  return { core, state, mint, calls, counters }
}

const REJECTED = { confirmed: false, reasonCode: 'unit' } as const

/** An anonymous read hands out `ISSUED`; `send` is the script's last request; then the host settles the round's chain. */
async function settled(h: ReturnType<typeof harness>, req: ProveHttpRequest, persona = 'alice') {
  await dispatchExchange(h.core, h.state, 'anonymous', { url: '/issue' })
  const last = await dispatchExchange(h.core, h.state, persona, req)
  assert.equal(h.calls.length, 2, 'nothing is sent between two hops of the script')
  await settleRoundChain(h.core, h.state, REJECTED, 'bfla')
  return last
}

const stampOf = (call: SendCall) =>
  call.custody?.({
    exchangeId: 'x',
    origin: ORIGIN,
    method: call.req.method,
    pathAndQuery: new URL(call.req.url).pathname,
  })

describe('the ablation control of a handed-on value', () => {
  test('the decoy is answered before the terminal is asked again and differs only in the value', async () => {
    const h = harness()
    const canary = String(h.mint('victimCanary'))
    const canaryPlain = h.state.mints.get(canary)!.plaintext
    await settled(h, {
      url: `/redeem?ref=${canary}&t=${ISSUED}`,
      headers: { 'x-chain': ISSUED, 'x-static': 'same' },
    })
    assert.deepEqual(
      h.calls.map(c => new URL(c.req.url).pathname),
      ['/issue', '/redeem', '/issue', '/redeem', '/redeem'],
    )
    const [, scriptCall, , decoyCall, realCall] = h.calls as SendCall[]
    const decoyValue = new URL(decoyCall!.req.url).searchParams.get('t')!

    // (b) same length, same alphabet, unequal at every position; every other leaf byte-identical.
    assert.equal(decoyValue.length, ISSUED.length)
    assert.ok(
      [...decoyValue].every(ch => HEX.includes(ch)),
      `decoy alphabet: ${decoyValue}`,
    )
    assert.ok(
      [...decoyValue].every((ch, i) => ch !== ISSUED[i]),
      'every position ablated',
    )
    const back = (text: string | undefined) => String(text).replaceAll(decoyValue, ISSUED)
    assert.equal(back(decoyCall!.req.url), realCall!.req.url)
    assert.equal(realCall!.req.url, scriptCall!.req.url)
    assert.deepEqual(
      Object.fromEntries(
        Object.entries(decoyCall!.req.headers ?? {}).map(([k, v]) => [k, back(v)]),
      ),
      realCall!.req.headers,
    )
    assert.ok(realCall!.req.url.includes(canaryPlain))
    assert.equal(decoyCall!.persona, realCall!.persona)

    // (a) strict host-order precedence: the decoy landed before the terminal was handed to the transport.
    const [decoyEx, real] = h.state.exchanges.slice(-2)
    const decoyOrder = roundHostOrder(h.state, decoyEx!.exchangeId)
    const realOrder = roundHostOrder(h.state, real!.exchangeId)
    assert.ok(
      decoyOrder.doneOrder! < realOrder.sentOrder!,
      JSON.stringify({ decoyOrder, realOrder }),
    )
    assert.ok(
      decoyCall!.finishedAt < realCall!.startedAt,
      'the terminal waits for the decoy answer',
    )

    // (c) the decoy is the kernel's ablation-control arm; no capability handle / injected digest on either.
    const decoyStamp = stampOf(decoyCall!)
    assert.deepEqual(decoyStamp, { replayAttempt: 'ablation_control' })
    assert.equal(stampOf(realCall!), undefined, 'the terminal carries no custody-bearing mint')
    const entry = (stamp: object | undefined) => ({ step: { arm: 'probe' }, ...stamp }) as never
    assert.equal(isCtrlArm(entry(decoyStamp)), true)
    assert.equal(isCtrlArm(entry(stampOf(realCall!))), false)
    assert.equal(decoyEx!.roleTag, 'chain_ablation')
    assert.deepEqual(decoyEx!.usedHandles, [])
    assert.deepEqual(real!.usedHandles, [canary])
    assert.equal(h.counters.get('coding_prove.chain_ablation_sent'), 1)
  })

  test('a decoy that gets no answer is counted, never recorded, and ends the chain', async () => {
    const h = harness(null, req => req.url.includes('/redeem') && !req.url.includes(ISSUED))
    await settled(h, { url: `/redeem?t=${ISSUED}` })
    assert.equal(h.counters.get('coding_prove.chain_receipt_refused.chain_ablation_unsent'), 1)
    assert.equal(h.counters.get('coding_prove.chain_ablation_sent'), undefined)
    assert.deepEqual(
      h.state.exchanges.map(e => e.path),
      ['/issue', '/redeem', '/issue'],
    )
  })

  test('a producer the round holds no host-order stamp of hands on nothing', async () => {
    for (const [isStamped, calls] of [
      [true, 5],
      [false, 2],
    ] as const) {
      const h = harness()
      const leak = await dispatchExchange(h.core, h.state, 'anonymous', { url: '/issue' })
      await dispatchExchange(h.core, h.state, 'alice', { url: `/redeem?t=${ISSUED}` })
      if (!isStamped) assert.ok(h.state.hostClock.byId.delete(leak.exchangeId))
      await settleRoundChain(h.core, h.state, REJECTED, 'bfla')
      assert.equal(h.calls.length, calls, `stamped: ${isStamped}`)
    }
  })

  test('a write is never asked again, and its decoy is never sent', async () => {
    const h = harness()
    await settled(h, { url: '/redeem', method: 'POST', json: { token: ISSUED } })
    assert.equal(h.calls.length, 2)
    const refused = 'coding_prove.chain_receipt_refused.chain_terminal_not_replayable'
    assert.equal(h.counters.get(refused), 1)
  })

  test('an unauthenticated decoy is recorded under the isolated chain_ablation ledger actor', async () => {
    const h = harness()
    const issued = await dispatchExchange(h.core, h.state, 'alice', { url: '/issue' })
    const { decoy, consumer } = await consume(h, 'anonymous', [handed(issued)], t => ({
      url: `/redeem?t=${t}`,
    }))
    // Never the anonymous persona id: no anonymous-control selection reads the decoy.
    assert.equal(decoy.actorPersona, 'chain_ablation:anonymous')
    assert.equal(decoy.roleTag, 'chain_ablation')
    assert.equal(consumer.actorPersona, 'anonymous')
  })

  test('a throttled decoy yields the round hold, and the terminal still rides a live one', async () => {
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime, { waitMaxMs: 2_000 }).forRun(
      'chain-yield',
    )
    let decoyThrottled = false
    const h = harness({
      barrier,
      // Throttle the first decoy send exactly once.
      throttle: req => {
        const url = new URL(req.url)
        if (decoyThrottled || url.pathname !== '/redeem' || url.searchParams.get('t') === ISSUED)
          return false
        decoyThrottled = true
        return true
      },
    })
    try {
      await settled(h, { url: `/redeem?t=${ISSUED}` })
      assert.equal(h.calls.length, 5, 'issue, redeem, then issue, decoy (after its sleep), redeem')
      const [issueCall, , , decoyCall, realCall] = h.calls as SendCall[]
      assert.equal(h.counters.get('coding_prove.quiesce.lease_yielded.throttle'), 1)
      assert.ok(
        issueCall!.req.leaseToken && decoyCall!.req.leaseToken && realCall!.req.leaseToken,
        'every hop rides a round hold (the transport refuses a released one)',
      )
      assert.notEqual(
        decoyCall!.req.leaseToken,
        issueCall!.req.leaseToken,
        'a fresh hold after the sleep',
      )
    } finally {
      barrier.dispose()
    }
  })
})
