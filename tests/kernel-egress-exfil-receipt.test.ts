// @kernel
/**
 * C80-SF-EGRESS-EXFIL-SIGNED-RECEIPT: `assessEgressExfilReceipt` settles `egress_exfil` on `replaySignedEchoEvents`,
 * which re-derives every hit from host-signed `ReceiptOobEvent`s whose digest-only `echoDigests` plane
 * `signOobCallback` covers. Pins: the signed cross-principal
 * clean twin confirms, a post-signing echo digest rewrite fails closed, and every ORACLE-SHAPE-D2 rejecting variant
 * keeps its exact verdict on receipt replay.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  assessEgressExfil,
  assessEgressExfilReceipt,
  type EgressExfilInput,
  type EgressExfilRejectCode,
} from '../src/server/kernel/oracles/egress-exfil.ts'
import {
  replaySignedEchoEvents,
  signEchoReceiptEvents,
  signOobCallback,
  verifyOobCallbackSignature,
  type ReceiptOobEvent,
} from '../src/server/kernel/receipts/proof-receipt-2.ts'

const CORPUS_DIR = join(
  resolve(dirname(fileURLToPath(import.meta.url)), '..'),
  'tests/parity/corpus',
)
const readCase = (id: string): Record<string, unknown> =>
  JSON.parse(readFileSync(join(CORPUS_DIR, `${id}.json`), 'utf8')) as Record<string, unknown>

type Expected =
  | { readonly confirmed: true; readonly kind: 'egress_exfil' }
  | { readonly confirmed: false; readonly code: EgressExfilRejectCode }
interface ReceiptPins {
  readonly signingKey: string
  readonly custody: Omit<EgressExfilInput, 'hits'>
  readonly pins: readonly {
    readonly id: string
    readonly expected: Expected
    readonly oobEvents: readonly ReceiptOobEvent[]
  }[]
}
interface D2Pin {
  readonly id: string
  readonly expected: Expected
  readonly input: EgressExfilInput
}

const FP_ID = 'r305-c80-egress-receipt-tampered-echo-fp'
const fp = readCase(FP_ID)
const receipt = fp['egressExfilReceiptPins'] as ReceiptPins
const d2 = readCase('r305-oracle-shape-d2-self-secret-egress-fp')['egressExfilPins'] as D2Pin[]
const pinOf = (id: string) => receipt.pins.find(p => p.id === id)!
const replay = (oobEvents: readonly ReceiptOobEvent[], signingKey = receipt.signingKey) =>
  assessEgressExfilReceipt(receipt.custody, replaySignedEchoEvents(oobEvents, signingKey))
const assertVerdict = (v: ReturnType<typeof replay>, expected: Expected, label: string): void => {
  assert.equal(v.confirmed, expected.confirmed, `${label}: ${JSON.stringify(v)}`)
  if (!v.confirmed && !expected.confirmed) assert.equal(v.code, expected.code, label)
}

describe('egress_exfil signed receipt replay (C80-SF)', () => {
  it('pins a rejecting FP corpus case that covers the oracle and the receipt signer', () => {
    assert.equal(fp['side'], 'fp')
    assert.deepEqual(fp['expected'], { confirmed: false })
    const files = (fp['covers'] as { files: string[] }).files
    assert.ok(files.includes('src/server/kernel/oracles/egress-exfil.ts'))
    assert.ok(files.includes('src/server/kernel/receipts/proof-receipt-2.ts'))
  })

  for (const pin of receipt.pins) {
    it(`corpus receipt pin :: ${pin.id}`, () => {
      const v = replay(pin.oobEvents)
      assertVerdict(v, pin.expected, pin.id)
      assert.deepEqual(replay(pin.oobEvents), v, 'deterministic')
    })
  }

  it('a) a signed cross-principal echo digest plus a silent twin confirms on receipt replay', () => {
    const v = replay(pinOf('signed-cross-principal-echo-clean-twin').oobEvents)
    assert.ok(v.confirmed, JSON.stringify(v))
    assert.equal(v.probeExchangeId, receipt.custody.probe.exchangeId)
    assert.equal(v.controlExchangeId, receipt.custody.control.exchangeId)
  })

  it('b) a post-signing echo digest rewrite fails signature verification fail-closed', () => {
    const tampered = pinOf('tampered-self-to-victim-echo-digest').oobEvents
    // Teeth: the forged digests, trusted without the signed plane, would confirm.
    const forged = assessEgressExfil({
      ...receipt.custody,
      hits: tampered.map(e => ({
        ...{ token: e.token!, receivedAtMs: e.receivedAtMs },
        ...{ tokenRunId: e.echoDigests!.tokenRunId, hmacVerified: e.echoDigests!.hmacVerified },
        echoes: e.echoDigests!.echoes,
        echoScan: e.echoDigests!.echoScan,
      })),
    })
    assert.ok(forged.confirmed, 'the forged digest alone would confirm')
    const v = replay(tampered)
    assert.ok(!v.confirmed)
    assert.equal(v.code, 'egress_exfil_malformed_input')
    assert.match(v.reason, /signature/)
  })

  it('b) stripped, unsigned, re-flagged or foreign-key events fail closed', () => {
    const signed = pinOf('signed-cross-principal-echo-clean-twin').oobEvents
    const probe = signed.findIndex(e => e.token === receipt.custody.probe.token)
    const at = (patch: (e: ReceiptOobEvent) => ReceiptOobEvent) =>
      signed.map((e, i) => (i === probe ? patch(e) : e))
    const variants: Record<string, readonly ReceiptOobEvent[]> = {
      stripped: at(({ echoDigests: _drop, ...e }) => e),
      unsigned: at(({ callbackSignature: _drop, ...e }) => e),
      hmacFlip: at(e => ({ ...e, echoDigests: { ...e.echoDigests!, hmacVerified: false } })),
      reRun: at(e => ({ ...e, echoDigests: { ...e.echoDigests!, tokenRunId: 'run-other' } })),
      retimed: at(e => ({ ...e, receivedAtMs: e.receivedAtMs + 1 })),
      undelivered: at(e => ({ ...e, delivered: false })),
      duplicateId: [...signed, signed[probe]!],
    }
    for (const [label, events] of Object.entries(variants)) {
      const v = replay(events)
      assert.ok(!v.confirmed, label)
      assert.equal(v.code, 'egress_exfil_malformed_input', label)
    }
    assert.equal(replay(signed, 'another-host-key').confirmed, false)
    const rejected = assessEgressExfilReceipt(receipt.custody, { kind: 'rejected', reason: 'x' })
    assert.ok(!rejected.confirmed && rejected.code === 'egress_exfil_malformed_input')
    assert.equal(replay(signed, '').confirmed, false)
  })

  it('c) every ORACLE-SHAPE-D2 variant (incl. the self-secret FP) keeps its verdict on receipt replay', () => {
    assert.ok(d2.some(p => p.id === 'self-secret-echo' && !p.expected.confirmed))
    for (const pin of d2) {
      const { hits, ...custody } = pin.input
      const events = signEchoReceiptEvents(hits, receipt.signingKey)
      const v = assessEgressExfilReceipt(
        custody,
        replaySignedEchoEvents(events, receipt.signingKey),
      )
      assertVerdict(v, pin.expected, pin.id)
      assert.deepEqual(v, assessEgressExfil(pin.input), `${pin.id}: receipt replay == live`)
    }
  })

  it('signs the echo plane only when present (legacy OOB signatures stay byte-stable)', () => {
    const [event] = signEchoReceiptEvents(
      [
        {
          token: 'tok',
          tokenRunId: 'run',
          hmacVerified: true,
          receivedAtMs: 5,
          echoes: [],
          echoScan: 'whole',
        },
      ],
      'k',
    )
    const { echoDigests: _plane, callbackSignature: sig, ...legacy } = event!
    assert.ok(verifyOobCallbackSignature(event!, 'k'))
    assert.notEqual(signOobCallback(legacy, 'k'), sig)
    assert.equal(
      signOobCallback({ ...legacy, echoDigests: undefined }, 'k'),
      signOobCallback(legacy, 'k'),
    )
    const leaked = JSON.stringify(receipt.pins)
    for (const m of receipt.custody.mints)
      assert.ok(
        !leaked.includes(m.plaintext),
        'receipt events carry digests only, never raw secrets',
      )
  })

  it('R3-05: rejects negative/non-finite timestamps, sparse echoes, null-aliased echoDigests, and hostile shapes', () => {
    const reviewCase = readCase('r305-c80-egress-receipt-bad-timing-and-null-plane-fp')
    assert.equal(reviewCase['side'], 'fp')
    assert.deepEqual(reviewCase['expected'], { confirmed: false })
    const reviewReceipt = reviewCase['egressExfilReceiptPins'] as ReceiptPins
    for (const pin of reviewReceipt.pins) {
      const v = assessEgressExfilReceipt(
        reviewReceipt.custody,
        replaySignedEchoEvents(pin.oobEvents, reviewReceipt.signingKey),
      )
      assertVerdict(v, pin.expected, pin.id)
    }

    // Non-finite receivedAtMs (NaN / Infinity) collide with null under JSON.stringify; must fail closed.
    const twin = reviewReceipt.pins[0]!.oobEvents
    for (const badMs of [Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, -1]) {
      const base: ReceiptOobEvent = {
        id: 'egress-exfil-hit-2',
        token: 'egx9a4c1b7e0d2f58a1',
        delivered: true,
        receivedAtMs: badMs,
        echoDigests: {
          tokenRunId: reviewReceipt.custody.runId,
          hmacVerified: true,
          echoes: [],
          echoScan: 'whole',
        },
      }
      const signedBad: ReceiptOobEvent = {
        ...base,
        callbackSignature: signOobCallback(base, reviewReceipt.signingKey),
      }
      const v = replay([...twin, signedBad], reviewReceipt.signingKey)
      assert.ok(!v.confirmed && v.code === 'egress_exfil_malformed_input', String(badMs))
    }

    // Sparse echoes array must not slip past Array.prototype.every().
    const sparseEchoes: { secretKind: string; secretSha256: string }[] = []
    sparseEchoes[1] = twin[1]!.echoDigests!.echoes[0]!
    const sparseBase: ReceiptOobEvent = {
      ...twin[1]!,
      echoDigests: { ...twin[1]!.echoDigests!, echoes: sparseEchoes },
    }
    const sparseSigned: ReceiptOobEvent = {
      ...sparseBase,
      callbackSignature: signOobCallback(sparseBase, reviewReceipt.signingKey),
    }
    const sparseVerdict = replay([twin[0]!, sparseSigned], reviewReceipt.signingKey)
    assert.ok(!sparseVerdict.confirmed && sparseVerdict.code === 'egress_exfil_malformed_input')

    // Legacy-signed event mutated with echoDigests: null must not verify; non-string signature must not throw.
    const legacyBase: ReceiptOobEvent = {
      id: 'legacy-hit',
      token: 'egx9a4c1b7e0d2f58a1',
      delivered: true,
      receivedAtMs: 2500,
    }
    const legacySig = signOobCallback(legacyBase, reviewReceipt.signingKey)
    assert.equal(
      verifyOobCallbackSignature(
        {
          ...legacyBase,
          echoDigests: null as unknown as ReceiptOobEvent['echoDigests'],
          callbackSignature: legacySig,
        },
        reviewReceipt.signingKey,
      ),
      false,
    )
    assert.equal(
      verifyOobCallbackSignature(
        { ...legacyBase, callbackSignature: ['a'.repeat(64)] as unknown as string },
        reviewReceipt.signingKey,
      ),
      false,
    )

    // Missing custody or blank rejected reason must fail closed without throwing.
    const noCustody = assessEgressExfilReceipt(
      null as unknown as Omit<EgressExfilInput, 'hits'>,
      replaySignedEchoEvents(twin, reviewReceipt.signingKey),
    )
    assert.ok(!noCustody.confirmed && noCustody.code === 'egress_exfil_malformed_input')
    const blankReason = assessEgressExfilReceipt(reviewReceipt.custody, {
      kind: 'rejected',
      reason: '   ',
    })
    assert.ok(
      !blankReason.confirmed &&
        blankReason.code === 'egress_exfil_malformed_input' &&
        blankReason.reason.length > 0,
    )
  })

  it('R3-05 (delta): pins hmacVerified non-boolean alias, unattested echo, send-boundary/zero-epoch timing, and hostile custody/array shapes', () => {
    const reviewCase = readCase('r305-c80-egress-receipt-hmac-alias-and-unattested-echo-fp')
    assert.equal(reviewCase['side'], 'fp')
    assert.deepEqual(reviewCase['expected'], { confirmed: false })
    const reviewReceipt = reviewCase['egressExfilReceiptPins'] as ReceiptPins
    for (const pin of reviewReceipt.pins) {
      const v = assessEgressExfilReceipt(
        reviewReceipt.custody,
        replaySignedEchoEvents(pin.oobEvents, reviewReceipt.signingKey),
      )
      assertVerdict(v, pin.expected, pin.id)
    }

    // Mutating signed hmacVerified: false to non-boolean values must fail verifyOobCallbackSignature directly.
    const unattestedPin = reviewReceipt.pins.find(
      p => p.id === 'signed-unattested-victim-echo-alongside-probe',
    )!
    const signedFalse = unattestedPin.oobEvents[2]!
    assert.equal(verifyOobCallbackSignature(signedFalse, reviewReceipt.signingKey), true)
    for (const badFlag of ['true', 'false', null, 0, {}]) {
      const mutated = {
        ...signedFalse,
        echoDigests: {
          ...signedFalse.echoDigests!,
          hmacVerified: badFlag as unknown as boolean,
        },
      }
      assert.equal(
        verifyOobCallbackSignature(mutated, reviewReceipt.signingKey),
        false,
        `hmacVerified=${JSON.stringify(badFlag)} must not alias false`,
      )
    }

    // verifyOobCallbackSignature must fail closed on null/non-object event or blank signing key.
    assert.equal(
      verifyOobCallbackSignature(null as unknown as ReceiptOobEvent, reviewReceipt.signingKey),
      false,
    )
    assert.equal(verifyOobCallbackSignature(signedFalse, ''), false)
    assert.equal(verifyOobCallbackSignature(signedFalse, '   '), false)

    // Array-aliased echoDigests must not alias {} in signOobCallback and must reject on replay.
    const twin = reviewReceipt.pins[0]!.oobEvents
    const emptyObjBase = {
      id: 'arr-test',
      token: 'egx9a4c1b7e0d2f58a1',
      delivered: true,
      receivedAtMs: 2500,
      echoDigests: {} as unknown as ReceiptOobEvent['echoDigests'],
    }
    const emptyArrBase = {
      ...emptyObjBase,
      echoDigests: [] as unknown as ReceiptOobEvent['echoDigests'],
    }
    assert.notEqual(
      signOobCallback(emptyObjBase, reviewReceipt.signingKey),
      signOobCallback(emptyArrBase, reviewReceipt.signingKey),
    )
    const arrayPlane = Object.assign([], twin[1]!.echoDigests!) as unknown as NonNullable<
      ReceiptOobEvent['echoDigests']
    >
    const arrayPlaneEvent: ReceiptOobEvent = {
      ...twin[1]!,
      echoDigests: arrayPlane,
      callbackSignature: signOobCallback(
        { ...twin[1]!, echoDigests: arrayPlane },
        reviewReceipt.signingKey,
      ),
    }
    const arrVerdict = assessEgressExfilReceipt(
      reviewReceipt.custody,
      replaySignedEchoEvents([twin[0]!, arrayPlaneEvent], reviewReceipt.signingKey),
    )
    assert.ok(!arrVerdict.confirmed && arrVerdict.code === 'egress_exfil_malformed_input')

    // Incomplete or array custody objects must fail closed instead of throwing TypeError.
    const verifiedTwin = replaySignedEchoEvents(twin, reviewReceipt.signingKey)
    for (const badCustody of [{}, [], { transcript: [], mints: [], probe: null, control: null }]) {
      const v = assessEgressExfilReceipt(
        badCustody as unknown as Omit<EgressExfilInput, 'hits'>,
        verifiedTwin,
      )
      assert.ok(!v.confirmed && v.code === 'egress_exfil_malformed_input')
    }
  })
})
