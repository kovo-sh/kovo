// @kernel
/**
 * Rung-1 (<5s) pin for the `oob_custody` Tier A causal readback window. A same-millisecond loopback receipt (1ms host
 * clock, `receivedAtMs === probe.startedAtMs`) confirms; an async 2-step flow (`202` queued, background fetch, then an
 * `afterRead` readback) confirms only when the broker `readback_served` receipt lands in [probe sent, afterRead ended]
 * and the attested secret is echoed by the afterRead body, never by a request plane or the control arm. Runs every
 * `oobBoundaryPins` entry of `tests/parity/corpus/r3-05-oob-custody-async-readback-window-fp.json` plus the host
 * assembly that forwards the readback span.
 * P2-2B-5: the retired oracle's edges settle on the causal kernel's readback tier, replayed control-first (the recorded
 * rounds send the inert control after the probe); the causal kernel orders a callback strictly after the send's host
 * ms, so the loopback edge moves its callback 1 ms past the send to keep pinning the receipt window's inclusive open.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { oobProbeReadbackOf } from '../src/server/verify/coding-prove/oob/trigger-lineage.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
  memberWritten,
} from './helpers/oob-boundary-causal-replay.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const OOB_FILE = 'src/server/kernel/oracles/oob-custody.ts'
/** The causal kernel's readback tier that replaced the retired oracle the corpus still covers. */
const TIER_FILE = 'src/server/kernel/causal/adapters/oob-boundary-tier.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: 'oob_custody'
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface WindowCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}

const corpus = JSON.parse(
  readFileSync(
    join(ROOT, 'tests', 'parity', 'corpus', 'r3-05-oob-custody-async-readback-window-fp.json'),
    'utf8',
  ),
) as WindowCase
const manifest = JSON.parse(
  readFileSync(join(ROOT, 'scripts', 'kernel-manifest.json'), 'utf8'),
) as { files: string[] }
/** Edge tests reassign top-level arms / planes on a structured clone of a corpus input. */
type MutableInput = { -readonly [K in keyof OobCustodyInput]: OobCustodyInput[K] }
const pin = (id: string): MutableInput => {
  const p = corpus.oobBoundaryPins.find(x => x.id === id)
  assert.ok(p, id)
  return structuredClone(p.input)
}
/**
 * The recorded round replayed control-first (`TWIN_FIRST`): the probe arm, its callbacks, its readback receipt and its
 * afterRead span shift later as one block, to 100 ms after the inert control ended (every token stays as recorded).
 */
const controlFirst = (recorded: OobCustodyInput): OobCustodyInput => {
  const input = memberWritten(recorded)
  const ctrl = input.inertControl
  if (!ctrl || ctrl.startedAtMs < input.probe.startedAtMs) return input
  const at = (ms: number) => ms + ctrl.endedAtMs + 100 - input.probe.startedAtMs
  const { probe, boundary: b } = input
  const rb = b?.readback
  const after = b?.probeReadback
  return {
    ...input,
    probe: {
      ...probe,
      startedAtMs: at(probe.startedAtMs),
      endedAtMs: at(probe.endedAtMs),
      observedUntilMs: at(probe.observedUntilMs),
      oobHits: probe.oobHits.map(h => ({ ...h, receivedAtMs: at(h.receivedAtMs) })),
    },
    boundary: b && {
      ...b,
      readback: rb && {
        ...rb,
        receipt: { ...rb.receipt, receivedAtMs: at(rb.receipt.receivedAtMs) },
      },
      probeReadback: after && {
        ...after,
        startedAtMs: at(after.startedAtMs),
        endedAtMs: at(after.endedAtMs),
      },
    },
  }
}
const verdictOf = (input: OobCustodyInput) => causalOobVerdict(controlFirst(input))
const ASYNC_TP = 'async-rb-tp-202-then-afterread'
const LOOPBACK_TP = 'async-rb-tp-same-ms-loopback'

describe('oob_custody async readback window corpus pins (@kernel)', () => {
  it('is a rejecting FP case on the manifest oob oracle with both timing twins and >= 5 FP variants', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, [OOB_FILE])
    assert.ok(manifest.files.includes(TIER_FILE))
    const tps = corpus.oobBoundaryPins.filter(p => p.side === 'tp').map(p => p.id)
    assert.deepEqual(tps, [LOOPBACK_TP, ASYNC_TP])
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 5)
    const ids = corpus.oobBoundaryPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length)
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }
})

describe('oob_custody async readback window edges (@kernel)', () => {
  it('sub-ms loopback: the window opens inclusively at probe start and stays closed one ms earlier', () => {
    const at = pin(LOOPBACK_TP)
    const p0 = at.probe.startedAtMs
    assert.equal(at.probe.oobHits[0]?.receivedAtMs, p0)
    assert.equal(at.boundary?.readback?.receipt.receivedAtMs, p0)
    // A callback stamped in the send's own host ms is no causal witness (strictly after the trigger).
    assert.deepEqual(verdictOf(at), { confirmed: false, reasonCode: 'oob_pre_trigger_hit' })
    /** The loopback twin with its callback at `hitMs` and its broker readback receipt at `receiptMs`. */
    const loopback = (hitMs: number, receiptMs: number) => {
      const input = pin(LOOPBACK_TP)
      const hit = input.probe.oobHits[0]
      const rb = input.boundary?.readback
      assert.ok(hit && rb && input.boundary)
      input.probe = { ...input.probe, oobHits: [{ ...hit, receivedAtMs: hitMs }] }
      input.boundary = {
        ...input.boundary,
        readback: { ...rb, receipt: { ...rb.receipt, receivedAtMs: receiptMs } },
      }
      return verdictOf(input)
    }
    assert.equal(loopback(p0 - 1, p0).reasonCode, 'oob_pre_trigger_hit')
    assert.deepEqual(loopback(p0 + 1, p0), { confirmed: true, reasonCode: 'confirmed' })
    assert.deepEqual(loopback(p0 + 1, p0 - 1), {
      confirmed: false,
      reasonCode: 'oob_readback_unattested',
    })
  })

  it('async 2-step: a receipt at exactly afterRead end confirms, one ms later does not', () => {
    const at = (offsetFromReadbackEnd: number) => {
      const input = pin(ASYNC_TP)
      const b = input.boundary
      assert.ok(b?.readback && b.probeReadback)
      const receivedAtMs = b.probeReadback.endedAtMs + offsetFromReadbackEnd
      input.boundary = {
        ...b,
        readback: { ...b.readback, receipt: { ...b.readback.receipt, receivedAtMs } },
      }
      return verdictOf(input)
    }
    assert.deepEqual(at(0), { confirmed: true, reasonCode: 'confirmed' })
    assert.deepEqual(at(1), { confirmed: false, reasonCode: 'oob_readback_unattested' })
  })

  it('without an afterRead exchange the window stays the probe exchange itself', () => {
    const input = pin(ASYNC_TP)
    const b = input.boundary
    assert.ok(b)
    input.boundary = { ...b, probeReadback: null }
    assert.deepEqual(verdictOf(input), { confirmed: false, reasonCode: 'oob_readback_unattested' })
  })

  it('an afterRead secret also echoed by the control response is not isolated', () => {
    const input = pin(ASYNC_TP)
    const b = input.boundary
    assert.ok(b?.readback)
    input.boundary = { ...b, controlResponseBody: `{"preview":"${b.readback.responseSecret}"}` }
    assert.equal(verdictOf(input).reasonCode, 'oob_readback_echo_not_isolated')
  })

  it('fails closed on a malformed readback span', () => {
    for (const [bad, reasonCode] of [
      [{ startedAtMs: Number.NaN }, 'oob_boundary_planes_unsealed'],
      [{ endedAtMs: 1 }, 'oob_boundary_planes_unsealed'],
      [{ responseText: 7 }, 'oob_external_blind_webhook_only'],
    ] as const) {
      const input = pin(ASYNC_TP)
      const b = input.boundary
      assert.ok(b?.probeReadback)
      input.boundary = { ...b, probeReadback: { ...b.probeReadback, ...bad } as never }
      assert.deepEqual(
        verdictOf(input),
        { confirmed: false, reasonCode },
        JSON.stringify(Object.keys(bad)),
      )
    }
  })
})

describe('oob_custody readback receipt stays inside the probe callback window (@kernel)', () => {
  const review = JSON.parse(
    readFileSync(
      join(ROOT, 'tests', 'parity', 'corpus', 'r3-05-oob-custody-late-readback-receipt-fp.json'),
      'utf8',
    ),
  ) as WindowCase

  it('is a rejecting FP case on the manifest oob oracle with an inclusive grace-edge TP twin', () => {
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.deepEqual(review.covers.files, [OOB_FILE])
    assert.deepEqual(
      review.oobBoundaryPins.map(p => `${p.side}:${p.id}`),
      ['tp:r305-late-rb-tp-receipt-at-grace-edge', 'fp:r305-late-rb-fp-receipt-past-grace'],
    )
  })

  for (const p of review.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const b = p.input.boundary
      assert.ok(b?.readback && b.probeReadback)
      // The afterRead closes after the receipt: only the probe callback window can reject it.
      assert.ok(b.probeReadback.endedAtMs > b.readback.receipt.receivedAtMs)
      assertOobBoundaryPinCausal(p)
    })
  }
})

describe('oob custody assembly forwards the host-timed readback span', () => {
  const log = new HostFactLog({ runId: 'run-async-readback-span' })
  const t0 = 1_760_000_000_000
  for (const [seq, startedAt, durationMs] of [
    [1, t0 + 500, 40],
    [2, t0 + 300, 20],
  ] as const) {
    log.recordExchange({
      exchangeId: `ex-readback-${seq}`,
      seq,
      origin: 'http://127.0.0.1:4999',
      method: 'GET',
      pathAndQuery: `/jobs/${seq}`,
      status: 200,
      requestHeaders: { accept: 'application/json' },
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"status":"done"}',
      startedAt,
      durationMs,
    })
  }
  const facts = log.orderedExchanges()

  it('spans the earliest start to the latest end with every readback request plane', () => {
    const rb = oobProbeReadbackOf(facts, '{"status":"done"}')
    assert.ok(rb)
    assert.equal(rb.startedAtMs, t0 + 300)
    assert.equal(rb.endedAtMs, t0 + 540)
    assert.match(rb.requestText, /GET \/jobs\/1/)
    assert.match(rb.requestText, /GET \/jobs\/2/)
    assert.equal(rb.responseText, '{"status":"done"}')
  })

  it('yields null without a body or readback exchanges (no untimed window widening)', () => {
    assert.equal(oobProbeReadbackOf(facts, ''), null)
    assert.equal(oobProbeReadbackOf([], '{"status":"done"}'), null)
  })
})
