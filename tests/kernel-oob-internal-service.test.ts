// @kernel
/**
 * C54 K3-OOB-INT: `oob_custody` consumes the unified internal sentinel `internal_hit` receipt. Tier A confirms an
 * internal-secret readback on any address class; blind Tier B (`internal_service_boundary`) confirms ONLY under
 * host-attested address-class disjointness (external callback base non-private, internal sentinel base private),
 * with every receipt in [probe sent, ended + grace] (same-millisecond tie included) and none in the control watch.
 * Runs every `oobBoundaryPins` entry of `tests/parity/corpus/c54-k3-oob-internal-service-boundary-fp.json`.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  evaluateOobCustody,
  oobReceiptBoundaryCode,
  type OobCustodyInput,
} from '../src/server/kernel/oracles/oob-custody.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const OOB_FILE = 'src/server/kernel/oracles/oob-custody.ts'

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface BoundaryCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}

const load = (name: string): BoundaryCase =>
  JSON.parse(readFileSync(join(ROOT, 'tests', 'parity', 'corpus', name), 'utf8')) as BoundaryCase
const corpus = load('c54-k3-oob-internal-service-boundary-fp.json')
const legacy = load('r3-05-oob-custody-readback-imds-fp.json')
const pinIn = (c: BoundaryCase, id: string): OobCustodyInput => {
  const p = c.oobBoundaryPins.find(x => x.id === id)
  assert.ok(p, id)
  return structuredClone(p.input)
}
const BLIND_TWIN = 'c54-k3-internal-service-blind-twin'

describe('oob_custody internal_service_boundary corpus pins (@kernel)', () => {
  it('is a rejecting FP case on the oob oracle file with both internal clean twins', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, [OOB_FILE])
    const tps = corpus.oobBoundaryPins.filter(p => p.side === 'tp').map(p => p.id)
    assert.deepEqual(tps, ['c54-k3-internal-readback-tier-a-twin', BLIND_TWIN])
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 10)
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateOobCustody(p.input)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, v.reason)
      if (!v.confirmed) assert.equal(v.boundaryTier, null)
    })
  }

  it('confirmed twins stamp the expected tier', () => {
    const a = evaluateOobCustody(pinIn(corpus, 'c54-k3-internal-readback-tier-a-twin'))
    assert.equal(a.boundaryTier, 'response_secret_readback')
    const b = evaluateOobCustody(pinIn(corpus, BLIND_TWIN))
    assert.equal(b.boundaryTier, 'internal_service_boundary')
    assert.equal(b.hitReceivedAtMs, pinIn(corpus, BLIND_TWIN).probe.startedAtMs)
  })

  it('blind FP pins differ from the blind twin only in internal receipts / address class', () => {
    const strip = (i: OobCustodyInput): unknown => {
      const {
        imdsReceipts: _r,
        addressClass: _a,
        ...rest
      } = i.boundary ?? {
        probeRequestText: '',
        probeResponseBody: '',
        controlRequestText: '',
        controlResponseBody: '',
      }
      return { ...i, boundary: rest }
    }
    const twin = strip(pinIn(corpus, BLIND_TWIN))
    for (const p of corpus.oobBoundaryPins.filter(x => x.side === 'fp'))
      assert.deepEqual(strip(p.input), twin, p.id)
  })
})

describe('oob_custody internal tier edge guards (@kernel)', () => {
  it('a Tier-A internal readback that is not echoed falls to the address-class gate', () => {
    const input = pinIn(corpus, 'c54-k3-internal-readback-tier-a-twin')
    const b = input.boundary!
    const unechoed = { ...input, boundary: { ...b, probeResponseBody: '{"ok":true}' } }
    assert.equal(evaluateOobCustody(unechoed).reasonCode, 'oob_internal_address_class_unattested')
    const disjoint = {
      ...unechoed,
      boundary: {
        ...unechoed.boundary,
        addressClass: { externalIsPrivate: false, internalIsPrivate: true },
      },
    }
    assert.equal(evaluateOobCustody(disjoint).boundaryTier, 'internal_service_boundary')
  })

  it('legacy imds_hit Tier B needs no address class and now admits the same-millisecond tie', () => {
    const twin = pinIn(legacy, 'k4-tier-b-imds-twin')
    assert.equal(evaluateOobCustody(twin).boundaryTier, 'internal_imds_boundary')
    const r = twin.boundary!.imdsReceipts![0]!
    const at = (receivedAtMs: number): OobCustodyInput => ({
      ...twin,
      boundary: { ...twin.boundary!, imdsReceipts: [{ ...r, receivedAtMs }] },
    })
    assert.equal(
      evaluateOobCustody(at(twin.probe.startedAtMs)).boundaryTier,
      'internal_imds_boundary',
    )
    const early = at(twin.probe.startedAtMs - 1)
    assert.equal(evaluateOobCustody(early).reasonCode, 'oob_imds_unattested')
  })

  it('receipt plane accepts the internal_service_boundary tier only on the carrier exchange', () => {
    const tier = 'internal_service_boundary' as const
    const ok = [{ custodyBoundary: { tier, probeExchangeId: 'ex_1' } }]
    assert.equal(oobReceiptBoundaryCode(ok, 'ex_1'), 'ok')
    assert.equal(oobReceiptBoundaryCode(ok, 'ex_2'), 'oob_external_blind_webhook_only')
    const bogus = [{ custodyBoundary: { tier: 'internal_hit' as never, probeExchangeId: 'ex_1' } }]
    assert.equal(oobReceiptBoundaryCode(bogus, 'ex_1'), 'oob_external_blind_webhook_only')
  })
})

describe('oob_custody internal sentinel secret isolation review pins (@kernel)', () => {
  const iso = load('r3-05-oob-custody-internal-shared-secret-fp.json')
  it('is a rejecting FP case on the oob oracle file with clean blind twins', () => {
    assert.equal(iso.side, 'fp')
    assert.equal(iso.expected.confirmed, false)
    assert.deepEqual(iso.covers.files, [OOB_FILE])
    const tps = iso.oobBoundaryPins.filter(p => p.side === 'tp').map(p => p.id)
    assert.deepEqual(tps, [
      'r305-int-iso-tp-blind-disjoint-twin',
      'r305-int-iso-tp-probe-response-only-echo',
    ])
    assert.ok(iso.oobBoundaryPins.filter(p => p.side === 'fp').length >= 5)
  })

  for (const p of iso.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateOobCustody(p.input)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, v.reason)
      assert.equal(v.boundaryTier, v.confirmed ? 'internal_service_boundary' : null)
    })
  }

  it('a legacy readback_served echo veto still falls through to an independent imds_hit tier', () => {
    const twin = pinIn(legacy, 'k4-tier-b-imds-twin')
    assert.equal(evaluateOobCustody(twin).boundaryTier, 'internal_imds_boundary')
  })
})
