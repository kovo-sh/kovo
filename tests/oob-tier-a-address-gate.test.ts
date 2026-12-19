/**
 * ABN-W1-OOB-TIER-A-GATE: a Tier A `response_secret_readback` whose echoed secret the per-probe internal sentinel
 * served (`internal_hit` receipt) clears the same closed `addressClassTier` address-class + carrier-writer gate as the
 * blind Tier B `internal_hit`, so a by-design public webhook / link preview that fetches a publicly routable,
 * co-hosted or unattested "internal" sentinel and echoes its body never confirms. An external `readback_served`
 * full-read is out of the gate's scope. Plus the registry's typed `receipt_unbuildable` schema / no-rule rejects.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  evaluateOobCustody,
  type OobCustodyInput,
} from '../src/server/kernel/oracles/oob-custody.ts'
import { evaluateTerminalOracle } from '../src/server/terminal-oracle-registry.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const OOB_FILE = 'src/server/kernel/oracles/oob-custody.ts'
const GATE_FILE = 'src/server/kernel/support/oob-internal-address-gate.ts'
const TWIN = 'abn-w1-tier-a-internal-readback-disjoint-member-twin'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface DecoyCase {
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}

const corpus = JSON.parse(
  readFileSync(
    join(ROOT, 'tests/parity/corpus/abn-w1-oob-tier-a-public-webhook-decoy-fp.json'),
    'utf8',
  ),
) as DecoyCase
const twin = (): OobCustodyInput => {
  const p = corpus.oobBoundaryPins.find(x => x.id === TWIN)
  assert.ok(p, TWIN)
  return structuredClone(p.input)
}

describe('oob_custody Tier A address-class gate: public-webhook decoy corpus pins (@kernel)', () => {
  it('is a rejecting FP case on the oob oracle file with one clean twin and >= 10 decoys', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, [
      OOB_FILE,
      GATE_FILE,
      'src/server/terminal-oracle-registry.ts',
    ])
    assert.deepEqual(
      corpus.oobBoundaryPins.filter(p => p.side === 'tp').map(p => p.id),
      [TWIN],
    )
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 10)
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      const v = evaluateOobCustody(p.input)
      assert.deepEqual({ confirmed: v.confirmed, reasonCode: v.reasonCode }, p.expected, v.reason)
      assert.equal(v.boundaryTier, v.confirmed ? 'response_secret_readback' : null)
    })
  }

  it('every decoy differs from the twin only in address class / writer / Tier B receipts', () => {
    const strip = (i: OobCustodyInput): unknown => {
      const { carrierWriterPrivilege: _w, ...probe } = i.probe
      const {
        addressClass: _a,
        imdsReceipts: _r,
        ...boundary
      } = i.boundary ?? {
        probeRequestText: '',
        probeResponseBody: '',
        controlRequestText: '',
        controlResponseBody: '',
      }
      return { ...i, probe, boundary }
    }
    const base = strip(twin())
    for (const p of corpus.oobBoundaryPins) assert.deepEqual(strip(p.input), base, p.id)
  })

  it('scope: an external readback_served Tier A full-read is not address-class gated', () => {
    const input = twin()
    const rb = input.boundary!.readback!
    const external: OobCustodyInput = {
      ...input,
      probe: { ...input.probe, carrierWriterPrivilege: null },
      boundary: {
        ...input.boundary!,
        addressClass: { externalIsPrivate: false, internalIsPrivate: false },
        imdsReceipts: [],
        readback: { ...rb, receipt: { ...rb.receipt, receiptKind: 'readback_served' } },
      },
    }
    const v = evaluateOobCustody(external)
    assert.equal(v.boundaryTier, 'response_secret_readback', v.reason)
  })

  it('a gated Tier A readback without the echo stays a soft miss (the blind tier decides)', () => {
    const input = twin()
    const quiet: OobCustodyInput = {
      ...input,
      boundary: { ...input.boundary!, probeResponseBody: '{"ok":true,"preview":null}' },
    }
    const v = evaluateOobCustody(quiet)
    assert.equal(v.boundaryTier, 'internal_service_boundary', v.reason)
  })
})

describe('terminal oracle registry: typed receipt_unbuildable single-hop rejects', () => {
  const log = (): HostFactLog =>
    new HostFactLog({ signingKey: 'abn-w1-host-signing-key-0123456789' })

  it('a schema-invalid single-hop receipt rejects as receipt_unbuildable', () => {
    const res = evaluateTerminalOracle(log(), { kind: 'single_hop', receipt: { not: 'a receipt' } })
    assert.equal(res.confirmed, false)
    assert.equal(res.familyOrRule, 'none')
    assert.equal(res.singleHop?.failureCode, 'receipt_unbuildable')
    assert.match(res.reason, /^Receipt failed schema validation: /)
    assert.ok(res.reason.length <= 400)
  })

  it('a receipt naming a class with no confirmation rule rejects as receipt_unbuildable', () => {
    const receipt = {
      vulnClass: 'abn_w1_unregistered_class',
      target: { origin: 'http://127.0.0.1:4100', method: 'GET', pathAndQuery: '/v1/items/1' },
      claimedDelta: 'no rule',
      exchangeIds: ['abn-w1-ex'],
      oobEventIds: [],
      browserTraceIds: [],
    }
    const res = evaluateTerminalOracle(log(), { kind: 'single_hop', receipt })
    assert.equal(res.confirmed, false)
    assert.equal(res.singleHop?.failureCode, 'receipt_unbuildable', res.reason)
    assert.match(res.reason, /No confirmation rule/)
  })
})
