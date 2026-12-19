/**
 * ORACLE-SHAPE-D1-OOB-3XX-SENTINEL: `oob-custody` Tier B `internal_redirect_boundary`. The broker answers the probe's
 * own HTTP callback with an attested 3xx (`redirect_served`, digest = sha256 of the sentinel token) to a per-probe
 * private internal sentinel; a target that FOLLOWS it into the sentinel confirms even in a private-network lab (no
 * address-class disjointness), while an unfollowed / refused redirect stays the blind-webhook veto. Rejecting FP
 * pin: `tests/parity/corpus/r305-oracle-shape-d1-oob-unfollowed-3xx-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateOobCustody,
  oobReceiptBoundaryCode,
  type OobCustodyInput,
} from '../src/server/kernel/oracles/oob-custody.ts'

const ROOT = join(dirname(fileURLToPath(import.meta.url)), '..')
const CASE_ID = 'r305-oracle-shape-d1-oob-unfollowed-3xx-fp'
const REVIEW_CASE_ID = 'r305-d1-oob-redirect-causality-and-token-plane-fp'
const REVIEW2_CASE_ID = 'r305-d1-oob-redirect-token-encoding-and-prehop-fp'
const ORACLE_FILE = 'src/server/kernel/oracles/oob-custody.ts'
interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: 'oob_custody'
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
const readJson = (rel: string): unknown => JSON.parse(readFileSync(join(ROOT, rel), 'utf8'))
const corpus = readJson(`tests/parity/corpus/${CASE_ID}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}
const signature = readJson(`tests/parity/pin-signatures/${CASE_ID}.json`) as {
  readonly id: string
}
const pinById = (id: string): Pin => {
  const p = corpus.oobBoundaryPins.find(x => x.id === id)
  assert.ok(p, `missing pin ${id}`)
  return p
}

describe('ORACLE-SHAPE-D1 oob 3xx redirect to internal sentinel (@kernel)', () => {
  it('is a rejecting FP case covering only oob-custody.ts with TP twins and a signature pin', () => {
    assert.equal(corpus.id, CASE_ID)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, [ORACLE_FILE])
    assert.equal(signature.id, CASE_ID)
    const ids = corpus.oobBoundaryPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
    const fps = corpus.oobBoundaryPins.filter(p => p.side === 'fp')
    assert.ok(fps.length >= 10 && fps.every(p => !p.expected.confirmed))
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'tp').every(p => p.expected.confirmed))
    assert.equal(
      /\bA[KS]IA/.test(readFileSync(join(ROOT, `tests/parity/corpus/${CASE_ID}.json`), 'utf8')),
      false,
    )
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = evaluateOobCustody(structuredClone(p.input))
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
      assert.equal(v.boundaryTier, v.confirmed ? 'internal_redirect_boundary' : null, p.id)
      assert.deepEqual(evaluateOobCustody(structuredClone(p.input)), v, `${p.id}: deterministic`)
    })
  }

  it('a followed redirect confirms on the HTTP callback time in a fully private lab topology', () => {
    const p = pinById('d1-followed-302-private-lab-twin')
    const ac = p.input.boundary?.addressClass
    assert.deepEqual(ac, { externalIsPrivate: true, internalIsPrivate: true })
    const v = evaluateOobCustody(structuredClone(p.input))
    assert.equal(v.confirmed, true)
    assert.equal(v.hitReceivedAtMs, p.input.probe.oobHits[0]?.receivedAtMs)
  })

  it('without the redirect hop the same private-lab internal hit stays the co-hosted webhook veto', () => {
    const input = structuredClone(pinById('d1-followed-302-private-lab-twin').input)
    const boundary = input.boundary
    assert.ok(boundary)
    const imdsReceipts = (boundary.imdsReceipts ?? []).filter(
      r => r.receiptKind !== 'redirect_served',
    )
    const v = evaluateOobCustody({ ...input, boundary: { ...boundary, imdsReceipts } })
    assert.equal(v.reasonCode, 'oob_internal_address_class_unattested')
  })

  it('a refused / unfollowed 302 is the blind external webhook shape (0 FP)', () => {
    for (const id of ['d1-unfollowed-302-external-only', 'd1-external-200-no-receipts']) {
      const v = evaluateOobCustody(structuredClone(pinById(id).input))
      assert.equal(v.reasonCode, 'oob_external_blind_webhook_only', id)
      assert.equal(v.boundaryTier, null, id)
    }
  })

  it('the receipt plane accepts the redirect tier only bound to the carrier exchange', () => {
    const ok = { tier: 'internal_redirect_boundary', probeExchangeId: 'ex_probe' } as const
    assert.equal(oobReceiptBoundaryCode([{ custodyBoundary: ok }], 'ex_probe'), 'ok')
    assert.equal(
      oobReceiptBoundaryCode([{ custodyBoundary: ok }], 'ex_other'),
      'oob_external_blind_webhook_only',
    )
    assert.equal(
      oobReceiptBoundaryCode([{ custodyBoundary: null }], 'ex_probe'),
      'oob_external_blind_webhook_only',
    )
  })
})

describe('R3-05 independent review redirect causality & sentinel-plane pins (@kernel)', () => {
  const reviewCorpus = readJson(`tests/parity/corpus/${REVIEW_CASE_ID}.json`) as typeof corpus
  const reviewSignature = readJson(`tests/parity/pin-signatures/${REVIEW_CASE_ID}.json`) as {
    readonly id: string
  }

  it('is a rejecting FP case on oob-custody.ts with a same-ms clean twin and signature pin', () => {
    assert.equal(reviewCorpus.id, REVIEW_CASE_ID)
    assert.equal(reviewSignature.id, REVIEW_CASE_ID)
    assert.equal(reviewCorpus.side, 'fp')
    assert.equal(reviewCorpus.expected.confirmed, false)
    assert.deepEqual(reviewCorpus.covers.files, [ORACLE_FILE])
    const ids = reviewCorpus.oobBoundaryPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'review pin ids are unique')
    const fps = reviewCorpus.oobBoundaryPins.filter(p => p.side === 'fp')
    assert.ok(fps.length >= 6 && fps.every(p => !p.expected.confirmed))
    const tps = reviewCorpus.oobBoundaryPins.filter(p => p.side === 'tp')
    assert.ok(tps.length >= 1 && tps.every(p => p.expected.confirmed))
  })

  for (const p of reviewCorpus.oobBoundaryPins) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = evaluateOobCustody(structuredClone(p.input))
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
      assert.equal(v.boundaryTier, v.confirmed ? 'internal_redirect_boundary' : null, p.id)
      assert.deepEqual(evaluateOobCustody(structuredClone(p.input)), v, `${p.id}: deterministic`)
    })
  }
})

describe('R3-05 independent review redirect pre-hop & token-encoding pins (@kernel)', () => {
  const review2Corpus = readJson(`tests/parity/corpus/${REVIEW2_CASE_ID}.json`) as typeof corpus
  const review2Signature = readJson(`tests/parity/pin-signatures/${REVIEW2_CASE_ID}.json`) as {
    readonly id: string
  }

  it('is a rejecting FP case on oob-custody.ts with a 32-hex clean twin and signature pin', () => {
    assert.equal(review2Corpus.id, REVIEW2_CASE_ID)
    assert.equal(review2Signature.id, REVIEW2_CASE_ID)
    assert.equal(review2Corpus.side, 'fp')
    assert.equal(review2Corpus.expected.confirmed, false)
    assert.deepEqual(review2Corpus.covers.files, [ORACLE_FILE])
    const ids = review2Corpus.oobBoundaryPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length, 'review2 pin ids are unique')
    const fps = review2Corpus.oobBoundaryPins.filter(p => p.side === 'fp')
    assert.ok(fps.length >= 6 && fps.every(p => !p.expected.confirmed))
    const tps = review2Corpus.oobBoundaryPins.filter(p => p.side === 'tp')
    assert.ok(tps.length >= 1 && tps.every(p => p.expected.confirmed))
  })

  for (const p of review2Corpus.oobBoundaryPins) {
    it(`${p.side} ${p.id} -> ${p.expected.reasonCode}`, () => {
      const v = evaluateOobCustody(structuredClone(p.input))
      assert.equal(v.reasonCode, p.expected.reasonCode, `${p.id}: ${v.reason}`)
      assert.equal(v.confirmed, p.expected.confirmed, p.id)
      assert.equal(v.boundaryTier, v.confirmed ? 'internal_redirect_boundary' : null, p.id)
      assert.deepEqual(evaluateOobCustody(structuredClone(p.input)), v, `${p.id}: deterministic`)
    })
  }
})
