/**
 * Rung-1 (<5s, $0) contract for decoy-first chain value ablation (`prove-chain-ablation.ts` via `dispatchExchange`): a
 * hop carrying a `kovo.bindFromHop` chain value is preceded on the wire by its ablation control, answered strictly
 * before the real request in host order; the decoy keeps the value's length and alphabet, differs at every position,
 * and leaves every other request leaf byte-identical; its fact stamp is the kernel's ablation-control arm and neither
 * request carries a capability handle or injected request digest; host-minted secret blanking is unchanged.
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
import {
  appendChainHop,
  bindChainValueFromHop,
  declareRoundChain,
} from '../src/server/verify/coding-prove/prove-chain-ledger.ts'
import { chainPlaneBindPortsOf } from '../src/server/verify/coding-prove/prove-chain-plane-capture.ts'
import type { ProveExchangeStamper } from '../src/server/verify/coding-prove/prove-exchange-custody.ts'
import { PROOF_ROUND_IO } from '../src/server/verify/coding-prove/prove-explore.ts'
import { buildProveHostCore } from '../src/server/verify/coding-prove/prove-host-core.ts'
import { dispatchExchange } from '../src/server/verify/coding-prove/prove-host-dispatch.ts'
import { roundMintApi } from '../src/server/verify/coding-prove/prove-host-mints.ts'
import { armQuietWindowAtRoundOpen } from '../src/server/verify/coding-prove/prove-quiet-window.ts'
import { roundHostOrder } from '../src/server/verify/coding-prove/prove-host-order.ts'
import { openRoundSandbox } from '../src/server/verify/coding-prove/prove-host-sandbox.ts'
import { blankMintedSecrets } from '../src/server/verify/coding-prove/prove-round-state.ts'
import {
  attestedPersonas,
  barrierQuiescePort,
  proveHostTestPorts,
} from './helpers/prove-host-test-ports.ts'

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
      if (wire && req.leaseToken !== undefined) wire.barrier.snapshotLease(req.leaseToken)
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

/** A round with a declared chain whose `/issue` hop bound ISSUED; returns its chain value handle. */
async function boundChain(h: ReturnType<typeof harness>): Promise<string> {
  declareRoundChain(h.state, [], () => {})
  const issued = await dispatchExchange(h.core, h.state, 'alice', {
    url: '/issue',
    method: 'POST',
    json: {},
  })
  appendChainHop(h.state, issued)
  return bindChainValueFromHop(h.state, issued, '/token', undefined, {
    maskMinted: t => t,
    plane: chainPlaneBindPortsOf(h.core, h.state),
  })
}

const stampOf = (call: SendCall) =>
  call.custody?.({
    exchangeId: 'x',
    origin: ORIGIN,
    method: call.req.method,
    pathAndQuery: new URL(call.req.url).pathname,
  })

describe('decoy-first chain value ablation', () => {
  test('the decoy is answered before the real request and differs only in the chain value', async () => {
    const h = harness()
    const chain = await boundChain(h)
    const canary = String(h.mint('victimCanary'))
    const canaryPlain = h.state.mints.get(canary)!.plaintext
    assert.equal(h.calls.length, 1, 'a hop without a chain value sends no decoy')
    const real = await dispatchExchange(h.core, h.state, 'alice', {
      url: `/redeem?ref=${canary}&t=${chain}`,
      method: 'POST',
      headers: { 'x-chain': chain, 'x-static': 'same' },
      json: { token: chain, note: canary, keep: 'same' },
    })
    assert.equal(h.calls.length, 3, 'issue, decoy, real')
    const [, decoyCall, realCall] = h.calls as [SendCall, SendCall, SendCall]
    const decoyValue = (JSON.parse(String(decoyCall.req.body)) as { token: string }).token

    // (b) same length, same alphabet, unequal at every position; every other leaf byte-identical.
    assert.equal(decoyValue.length, ISSUED.length)
    assert.ok(
      [...decoyValue].every(ch => HEX.includes(ch)),
      `decoy alphabet: ${decoyValue}`,
    )
    assert.notEqual(decoyValue, ISSUED)
    assert.ok(
      [...decoyValue].every((ch, i) => ch !== ISSUED[i]),
      'every position ablated',
    )
    const back = (text: string | undefined) => String(text).replaceAll(decoyValue, ISSUED)
    assert.equal(back(decoyCall.req.url), realCall.req.url)
    assert.equal(back(decoyCall.req.body), realCall.req.body)
    assert.deepEqual(
      Object.fromEntries(Object.entries(decoyCall.req.headers ?? {}).map(([k, v]) => [k, back(v)])),
      realCall.req.headers,
    )
    assert.ok(String(realCall.req.body).includes(ISSUED) && realCall.req.url.includes(canaryPlain))
    assert.equal(decoyCall.persona, realCall.persona)

    // (a) strict host-order precedence: the decoy landed before the real request was handed to the transport.
    const decoyEx = h.state.exchanges.at(-2)!
    assert.equal(real, h.state.exchanges.at(-1))
    const decoyOrder = roundHostOrder(h.state, decoyEx.exchangeId)
    const realOrder = roundHostOrder(h.state, real.exchangeId)
    assert.ok(
      decoyOrder.doneOrder! < realOrder.sentOrder!,
      JSON.stringify({ decoyOrder, realOrder }),
    )
    assert.ok(decoyCall.finishedAt < realCall.startedAt, 'the real send waits for the decoy answer')

    // (c) the decoy is the kernel's ablation-control arm; no capability handle / injected digest on either.
    const decoyStamp = stampOf(decoyCall)
    assert.deepEqual(decoyStamp, { replayAttempt: 'ablation_control' })
    assert.equal(stampOf(realCall), undefined, 'the real hop carries no custody-bearing mint')
    const entry = (stamp: object | undefined) => ({ step: { arm: 'probe' }, ...stamp }) as never
    assert.equal(isCtrlArm(entry(decoyStamp)), true)
    assert.equal(isCtrlArm(entry(stampOf(realCall))), false)
    for (const call of [decoyCall, realCall]) {
      const stamp = (stampOf(call) ?? {}) as Record<string, unknown>
      assert.equal('capabilityHandle' in stamp, false)
      assert.equal('injectedRequestDigests' in stamp, false)
    }
    assert.equal(decoyEx.roleTag, 'chain_ablation')
    assert.equal(decoyEx.usedHandles.includes(chain), false)
    assert.equal(decoyEx.usedHandles.includes(canary), false)
    assert.ok(real.usedHandles.includes(chain) && real.usedHandles.includes(canary))
    assert.equal(
      h.state.canaries.find(c => c.handle === canary)?.mintedInExchangeId,
      real.exchangeId,
    )
    assert.equal(h.counters.get('coding_prove.chain_ablation_sent'), 1)
    assert.deepEqual(appendChainHop(h.state, real), { step: 1, edges: 1 })
  })

  test('a decoy that gets no answer is counted, never recorded, and the real request still goes out', async () => {
    const h = harness(null, req => req.url.includes('/redeem') && !req.url.includes(ISSUED))
    const chain = await boundChain(h)
    const real = await dispatchExchange(h.core, h.state, 'alice', { url: `/redeem?t=${chain}` })
    assert.equal(real.status, 200)
    assert.equal(h.counters.get('coding_prove.chain_ablation_not_sent.egress_refused'), 1)
    assert.equal(h.counters.get('coding_prove.chain_ablation_sent'), undefined)
    assert.deepEqual(
      h.state.exchanges.map(e => e.path),
      ['/issue', '/redeem'],
    )
  })

  test('an unauthenticated hop gets its decoy, recorded under the isolated chain_ablation ledger actor', async () => {
    const h = harness()
    const chain = await boundChain(h)
    await dispatchExchange(h.core, h.state, 'anonymous', {
      url: '/redeem',
      method: 'POST',
      json: { token: chain },
    })
    assert.equal(h.calls.length, 3, 'issue + decoy + real')
    assert.equal(h.counters.get('coding_prove.chain_ablation_sent'), 1)
    assert.equal(h.counters.get('coding_prove.chain_ablation_not_sent.egress_refused'), undefined)
    const decoyEx = h.state.exchanges.at(-2)!
    // Never the anonymous persona id: no anonymous-control selection reads the decoy.
    assert.equal(decoyEx.actorPersona, 'chain_ablation:anonymous')
    assert.equal(decoyEx.roleTag, 'chain_ablation')
    assert.equal(h.state.exchanges.at(-1)!.actorPersona, 'anonymous')
  })

  test('(d) host-minted secret blanking is unchanged by the decoy mints', async () => {
    const h = harness()
    const chain = await boundChain(h)
    const canary = String(h.mint('victimCanary'))
    const canaryPlain = h.state.mints.get(canary)!.plaintext
    const real = await dispatchExchange(h.core, h.state, 'alice', {
      url: '/redeem',
      method: 'POST',
      json: { token: chain, note: canary },
    })
    const decoyEx = h.state.exchanges.at(-2)!
    // Chain values (and their decoys) are target-produced, never host secrets: kept verbatim; the canary is blanked.
    assert.equal(
      blankMintedSecrets(real.requestBody, h.state),
      JSON.stringify({ token: ISSUED, note: '' }),
    )
    const decoyBody = JSON.parse(String(decoyEx.requestBody)) as { token: string; note: string }
    assert.equal(decoyBody.note, canaryPlain)
    assert.equal(
      blankMintedSecrets(decoyEx.requestBody, h.state),
      JSON.stringify({ token: decoyBody.token, note: '' }),
    )
    assert.equal(blankMintedSecrets(real.requestBody, h.state, canaryPlain), real.requestBody)
  })

  test('a throttled decoy that yields the round hold hands its re-resolved lease to the real hop', async () => {
    const barrier = new OriginQuiesceBarrierRegistry(liveHostRuntime, { waitMaxMs: 2_000 }).forRun(
      'chain-yield',
    )
    let decoyThrottled = false
    const h = harness({
      barrier,
      // Throttle the first `/redeem` send (the decoy, always sent first) exactly once.
      throttle: req => {
        if (decoyThrottled || new URL(req.url).pathname !== '/redeem') return false
        decoyThrottled = true
        return true
      },
    })
    try {
      const chain = await boundChain(h)
      const real = await dispatchExchange(h.core, h.state, 'alice', {
        url: '/redeem',
        method: 'POST',
        json: { token: chain },
      })
      assert.equal(real.status, 200)
      assert.equal(h.calls.length, 3, 'issue, decoy (after its throttle sleep), real')
      const [issueCall, decoyCall, realCall] = h.calls as [SendCall, SendCall, SendCall]
      assert.equal(h.counters.get('coding_prove.quiesce.lease_yielded.throttle'), 1)
      assert.ok(
        issueCall.req.leaseToken && decoyCall.req.leaseToken,
        'every hop rides a round hold',
      )
      assert.notEqual(
        decoyCall.req.leaseToken,
        issueCall.req.leaseToken,
        'a fresh hold after the sleep',
      )
      assert.equal(
        realCall.req.leaseToken,
        decoyCall.req.leaseToken,
        'the real hop rides the live hold',
      )
    } finally {
      barrier.dispose()
    }
  })
})
