/**
 * OPUS56 A2 clean-twin FP seals (Rung 1, <5s, $0, zero internal mocks).
 *
 * A2#1 composite `xss_stored` browser pivot (`chainBrowserPivotOf` in `prove-chain-ledger.ts`, kernel
 * `composite-receipt-2.ts` / `composite-receipt-6.ts`), over the real 127.0.0.1 notes target + prove host of
 * `helpers/chain-browser-pivot-harness.ts`:
 *   + a silent pre-plant clean twin (`role: 'control'`, same viewer, same page) and a sole planting hop reach the
 *     untouched kernel, whose edge judgment confirms once the plant's write taint is lifted;
 *   - no clean twin, a twin that executed, a twin of another persona or another route, two chain hops carrying the
 *     nonce, or an off-chain write that also committed it refuse before the kernel (0 FP);
 *   - the kernel rejects a browser hop citing a foreign-origin executing trace beside its same-origin one (0 FP).
 *
 * A2#3 OOB silence over dropped listener receipts (`canary-broker-listener-drops.ts`, `oob-direct-internal-control.ts`,
 * kernel `directInternalRefused`): a real loopback `CanaryBroker` stamps an IP-rate-limited (`429`) ingress and a hit
 * past the per-token hit ceiling as windowed drops; the host relays them as `listener_dropped` receipts; the kernel
 * refuses silence on any one (corpus `r305-o56-a2-composite-browser-exec-oob-silence-fp` pins).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { after, before, describe, it } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import type { CompositeProofReceipt } from '../src/server/composite-receipt.ts'
import { HostFactLog, type HostExchangeFact } from '../src/server/host-fact-log.ts'
import {
  directInternalRefused,
  LISTENER_DROPPED_RECEIPT_KIND,
  type OobSentinelReceipt,
} from '../src/server/kernel/support/oob-custody-trigger.ts'
import { foldStatus } from '../src/server/kernel/support/typed-outcome.ts'
import '../src/server/storage/oob-relay.ts'
import {
  directInternalControlOf,
  type DirectInternalRoundCarrier,
} from '../src/server/verify/coding-prove/support/oob-direct-internal-control.ts'
import type { HostOobCarrierCustody } from '../src/server/verify/coding-prove/support/oob-custody-assembly.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/support/oob-round-input.ts'
import {
  PAYLOAD,
  composites,
  count,
  runPivot,
  untaintedPlantVerdict,
} from './helpers/chain-browser-pivot-harness.ts'
import { assertOobBoundaryPinCausal } from './helpers/oob-boundary-causal-replay.ts'

// --- A2#1 composite browser pivot -----------------------------------------------------------------------------------

const TWIN = (persona = 'root', url = "'/notes/100'") =>
  `await kovo.browser.visit('${persona}', ${url}, { attestationNonce: n, role: 'control' })`
const PLANT = `const w = await kovo.http('alice', '/notes', { method: 'POST', json: { text: ${PAYLOAD('n')} } })`
const VIEW = `await kovo.browser.visit('root', '/notes/' + (await w.json()).id, { attestationNonce: n, role: 'probe' })`

const script = (...lines: string[]): string =>
  ['kovo.chain()', "const n = kovo.mint('browserExecNonce')", ...lines].join('\n')

const refusedWith = (counters: readonly string[], code: string): boolean =>
  count(counters, `coding_prove.chain_receipt_refused.${code}`) >= 1

describe('A2#1 composite xss_stored pivot: clean twin, sole planter, executing traces on the hop origin', () => {
  it('+ a silent pre-plant same-page twin and a sole planting hop reach the kernel (edge verifies)', async () => {
    const { counters, kernelCalls } = await runPivot(
      'raw',
      script(TWIN(), PLANT, 'kovo.hop(w)', VIEW),
    )
    const calls = composites(kernelCalls)
    assert.equal(calls.length, 1, counters.join(','))
    const verdict = untaintedPlantVerdict(calls[0]!)
    assert.equal(verdict.confirmed, true, verdict.reason)
  })

  const refusals: ReadonlyArray<readonly [string, string, string]> = [
    [
      'no clean-twin control navigation',
      script(PLANT, 'kovo.hop(w)', VIEW),
      'chain_async_pivot_twin_missing',
    ],
    [
      'a clean twin that executed the stored nonce',
      script(PLANT, 'kovo.hop(w)', TWIN('root', "'/notes/' + (await w.json()).id"), VIEW),
      'chain_async_pivot_twin_fired',
    ],
    [
      'a clean twin of another persona',
      script(TWIN('alice'), PLANT, 'kovo.hop(w)', VIEW),
      'chain_async_pivot_twin_uncontrolled',
    ],
    [
      'a clean twin of another route',
      script(TWIN('root', "'/elsewhere'"), PLANT, 'kovo.hop(w)', VIEW),
      'chain_async_pivot_twin_uncontrolled',
    ],
    [
      'two chain hops carrying the nonce',
      script(
        TWIN(),
        PLANT,
        'kovo.hop(w)',
        PLANT.replace('const w', 'const w2'),
        'kovo.hop(w2)',
        VIEW,
      ),
      'chain_async_pivot_planter_ambiguous',
    ],
    [
      'an off-chain write that also committed the nonce',
      script(TWIN(), PLANT, 'kovo.hop(w)', PLANT.replace('const w', 'const w2'), VIEW),
      'chain_async_pivot_planter_ambiguous',
    ],
  ]
  for (const [label, body, code] of refusals) {
    it(`- ${label} refuses before the kernel (${code})`, async () => {
      const { out, counters, kernelCalls } = await runPivot('raw', body)
      assert.equal(out.confirmed, false)
      assert.ok(refusedWith(counters, code), counters.join(','))
      assert.equal(composites(kernelCalls).length, 0)
    })
  }

  it('- the kernel rejects a foreign-origin executing trace cited beside the same-origin one', async () => {
    const { kernelCalls } = await runPivot('raw', script(TWIN(), PLANT, 'kovo.hop(w)', VIEW))
    const [call] = composites(kernelCalls)
    assert.ok(call)
    const browserHop = call.receipt.hops.at(-1)!
    assert.equal(browserHop.surface, 'browser')
    const transcript = call.log.toHostSignedTranscript()
    const plant = new Set(call.receipt.hops[0]?.exchangeIds ?? [])
    const entries = (transcript.entries ?? []).map(e => {
      if (!plant.has(e.exchangeId)) return e
      const { cleanSession: _taint, ...rest } = e
      return rest
    })
    const real = (transcript.browserTraces ?? []).find(t => t.id === browserHop.browserTraceIds[0])
    assert.ok(real && (real.sinks?.length ?? 0) > 0)
    const verdictWith = (origin: string) => {
      const { hostSignature: _sig, ...unsigned } = real
      const foreign = { ...unsigned, id: `${real.id}-foreign`, origin }
      const log = HostFactLog.fromTranscript(
        { ...transcript, entries, browserTraces: [...(transcript.browserTraces ?? []), foreign] },
        { runId: 'c82-chain-browser-pivot' },
      )
      const hops = call.receipt.hops.map(h =>
        h === browserHop ? { ...h, browserTraceIds: [...h.browserTraceIds, foreign.id] } : h,
      )
      const receipt: CompositeProofReceipt = { ...call.receipt, hops }
      return call.evaluate(log, { ...(call.pointer as object), receipt })
    }
    // The hop-origin seal is the first gate to reject (before any per-trace persona gate); the untouched receipt
    // (its one executing trace on the hop origin) confirms in the `+` case above.
    const offOrigin = verdictWith('http://127.0.0.1:9')
    assert.equal(offOrigin.confirmed, false)
    assert.ok(offOrigin.reason?.includes('executing browser trace'), offOrigin.reason)
  })
})

// --- A2#3 OOB dropped listener receipts -----------------------------------------------------------------------------

/** Mid-bucket fixed broker clock (a drop's `Retry-After` bucket never straddles the queried windows below). */
const T = 1_800_000_000_500

describe('A2#3 OOB silence: dropped listener receipts fail the direct-internal silence closed', () => {
  let broker: CanaryBroker
  let base = ''
  before(async () => {
    broker = new CanaryBroker({
      publicProfile: { allowlist: ['*'] },
      now: () => T,
      maxCallbacksPerIpWindow: 1,
    })
    const info = await broker.startListener({ host: '127.0.0.1', port: 0 })
    assert.ok(info.localBaseUrl)
    base = info.localBaseUrl
  })
  after(async () => {
    await broker.stopListener()
    broker.closeOob()
  })

  it('a real 429-throttled ingress is a windowed rate_limited drop', async () => {
    const canary = broker.mintCanary('run-a2-drop', 'ssrf-probe', 'https://target.example')
    assert.equal((await fetch(`${base}/c/${canary.token}?n=1`)).status, 200)
    const limited = await fetch(`${base}/c/${canary.token}?n=2`)
    assert.equal(limited.status, 429)
    await limited.text()
    assert.deepEqual(broker.listenerDropsBetween(T - 100, T + 100), [
      { cause: 'rate_limited', atMs: T - 100, count: 1 }, // the bucket start clamped into the window
    ])
    assert.deepEqual(broker.listenerDropsBetween(T + 5_000, T + 6_000), [], 'outside the watch')
  })

  it('hits past the per-token hit ceiling are token_hit_ceiling drops', async () => {
    const flood = new CanaryBroker({
      publicProfile: { allowlist: ['*'] },
      now: () => T + 10_000,
      maxCallbacksPerIpWindow: 1_000,
    })
    const info = await flood.startListener({ host: '127.0.0.1', port: 0 })
    try {
      const canary = flood.mintCanary('run-a2-ceiling', 'ssrf-probe', 'https://target.example')
      for (let i = 0; i < 51; i += 1)
        assert.equal((await fetch(`${info.localBaseUrl}/c/${canary.token}?n=${i}`)).status, 200)
      assert.equal(flood.checkCanary(canary.token).hits.length, 50)
      const drops = flood.listenerDropsBetween(T + 10_000, T + 10_000)
      assert.deepEqual(
        drops.map(d => [d.cause, d.count]),
        [['token_hit_ceiling', 1]],
      )
    } finally {
      await flood.stopListener()
      flood.closeOob()
    }
  })

  it('the host producer relays every windowed drop as a listener_dropped receipt', () => {
    const log = new HostFactLog({ runId: 'run-a2-drop' })
    const record = (exchangeId: string, url: string) =>
      log.recordExchange({
        ...{ exchangeId, method: 'POST', url, origin: 'https://media.example.test' },
        ...{ pathAndQuery: '/api/v1/link-preview', status: 403, requestHeaders: {} },
        ...{ rawRequestBody: `{"url":"${url}"}`, responseHeaders: {}, rawResponseBody: '' },
        ...{ actor: null, sessionRole: 'probe', startedAt: T - 400, endedAt: T - 300 },
      })
    record('ex-probe', 'probe-carrier')
    record('ex-direct', 'direct-carrier')
    const facts = log.orderedExchanges()
    const custody = (role: HostOobCarrierCustody['role']): HostOobCarrierCustody => ({
      ...{ role, issuedAtMs: T - 400, sends: 1, observedUntilMs: T + 400 },
      ...{ hits: [], receipts: [] },
    })
    const carrier = (fact: HostExchangeFact, token: string, role: 'live' | 'internal') =>
      ({
        fact,
        token,
        slot: 'body.url',
        role,
        custody: custody(role),
      }) satisfies DirectInternalRoundCarrier
    const probe = carrier(facts[0]!, 'probe-carrier', 'live')
    const direct = carrier(facts[1]!, 'direct-carrier', 'internal')
    const controlOf = (
      dropsBetween: (o: number, c: number) => ReturnType<CanaryBroker['listenerDropsBetween']>,
    ) =>
      directInternalControlOf([probe, direct], probe, null, {
        ...{ twinOfProbe: c => c.slot === probe.slot, requestText: f => f.rawRequestBody ?? '' },
        ...{ startMs: () => T - 400, endMs: () => T - 300, pathTemplate: f => f.pathAndQuery },
        dropsBetween,
      })
    const dropped = controlOf((o, c) => broker.listenerDropsBetween(o, c))
    assert.ok(dropped)
    assert.deepEqual(
      dropped.listenerReceipts.map(r => [r.receiptKind, r.protocol]),
      [[LISTENER_DROPPED_RECEIPT_KIND, 'rate_limited']],
    )
    const quiet = controlOf(() => [])
    assert.deepEqual(quiet?.listenerReceipts, [])
  })
})

// --- corpus pins: the kernel's silence check over dropped receipts ---------------------------------------------------

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: string
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const CASE_ID = 'r305-o56-a2-composite-browser-exec-oob-silence-fp'
const corpus = JSON.parse(
  readFileSync(new URL(`./parity/corpus/${CASE_ID}.json`, import.meta.url), 'utf8'),
) as { id: string; side: string; expected: { confirmed: boolean }; oobBoundaryPins: readonly Pin[] }

/** The kernel's direct-internal refusal over one pin input (the oracle's own arm / receipt projection). */
function refusedDirectInternal(input: OobCustodyInput): boolean {
  const b = input.boundary!
  const ctrl = input.inertControl!
  const hits: readonly OobSentinelReceipt[] = (b.imdsReceipts ?? []).filter(
    r => r.receiptKind === 'internal_hit',
  )
  const sameShape = (c: { origin: string; method: string; pathTemplate: string }, p: typeof c) =>
    c.origin === p.origin && c.method === p.method && c.pathTemplate === p.pathTemplate
  return directInternalRefused(
    b as Parameters<typeof directInternalRefused>[0],
    input.probe,
    { exchangeId: ctrl.exchangeId, token: ctrl.token },
    hits,
    input.graceMs ?? 0,
    { sameShape, fold: foldStatus },
  )
}

describe(`A2#3 corpus ${CASE_ID} (@kernel)`, () => {
  it('is a rejecting FP case with silent clean twins and dropped-receipt FP pins', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.oobBoundaryPins.some(p => p.side === 'tp'))
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 3)
  })
  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side} ${p.id}: the direct-internal control is ${p.expected.confirmed ? 'refused + silent' : 'never silent'}`, () => {
      const drops = (p.input.boundary?.directInternalControl?.listenerReceipts ?? []).filter(
        r => r.receiptKind === LISTENER_DROPPED_RECEIPT_KIND,
      )
      assert.equal(drops.length > 0, p.side === 'fp')
      assert.equal(refusedDirectInternal(structuredClone(p.input)), p.expected.confirmed)
      assertOobBoundaryPinCausal(p)
    })
  }
})
