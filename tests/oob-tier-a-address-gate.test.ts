/**
 * ABN-W1-OOB-TIER-A-GATE: a Tier A `response_secret_readback` whose echoed secret the per-probe internal sentinel
 * served (`internal_hit` receipt) clears the same closed `addressClassTier` address-class + carrier-writer gate as the
 * blind Tier B `internal_hit`, so a by-design public webhook / link preview that fetches a publicly routable,
 * co-hosted or unattested "internal" sentinel and echoes its body never confirms. Audit 12: an external
 * `readback_served` full-read confirms only off a host-attested private external base. Plus the registry's typed `receipt_unbuildable` schema / no-rule rejects.
 * Every pin replays on the causal kernel (the retired K4 oracle and gate files stay the corpus's `covers` entries).
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { evaluateTerminalOracle } from '../src/server/terminal-oracle-registry.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
  oobBoundaryPinCausalDelta,
  oobBoundaryPinCode,
  settleOobBoundaryPin,
} from './helpers/oob-boundary-causal-replay.ts'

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
/**
 * The legacy pin with its inert control re-sequenced control-first (the causal kernel's `TWIN_FIRST`): the control is
 * sent and answered before the probe, its host custody token re-minted at its new send (`kovo-oob1` HMAC binding).
 */
const controlFirst = (i: OobCustodyInput): OobCustodyInput => {
  const c = i.inertControl
  if (!c) return i
  const shift = c.startedAtMs - i.probe.startedAtMs + 2_000
  const startedAtMs = c.startedAtMs - shift
  const iat = String(startedAtMs - 500)
  const bound = ['kovo-oob1', i.runId, c.exchangeId, new URL(c.origin).origin, iat].join('\0')
  const mac = createHmac('sha256', i.hmacKey).update(bound).digest('base64url')
  const token = `kovo-oob1.${iat}.${mac}`
  return { ...i, inertControl: { ...c, token, startedAtMs, endedAtMs: c.endedAtMs - shift } }
}
/** The causal kernel's derived K4 boundary tier of a confirmed settlement, else `null`. */
const tierOf = (i: OobCustodyInput): string | null => {
  const r = settleOobBoundaryPin(i)
  return r.ok && r.evidence.effect === 'oob_callback' ? r.evidence.oobBoundaryTier : null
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
      assertOobBoundaryPinCausal(p)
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

  /** The twin's Tier A full-read re-cut as an external `readback_served` with the given raw external base class. */
  const externalReadback = (
    externalIsPrivate: boolean | null,
    carrierWriterPrivilege: 'member' | 'admin' | 'owner' | null = 'member',
  ): OobCustodyInput => {
    const input = controlFirst(twin())
    const rb = input.boundary!.readback!
    return {
      ...input,
      probe: { ...input.probe, carrierWriterPrivilege },
      boundary: {
        ...input.boundary!,
        addressClass: { externalIsPrivate, internalIsPrivate: false },
        imdsReceipts: [],
        readback: { ...rb, receipt: { ...rb.receipt, receiptKind: 'readback_served' } },
      },
    }
  }

  it('Audit 12 FP: an external readback_served full-read off a public / unattested base never confirms', () => {
    // A link previewer that blocks private addresses, fetches a public URL and shows the body (by design).
    for (const externalIsPrivate of [false, null]) {
      const input = externalReadback(externalIsPrivate)
      assert.equal(tierOf(input), null, String(externalIsPrivate))
      assert.deepEqual(causalOobVerdict(input), {
        confirmed: false,
        reasonCode: 'oob_external_blind_webhook_only',
      })
    }
    const { boundary, ...noClass } = externalReadback(false)
    const { addressClass: _a, ...bare } = boundary!
    assert.equal(causalOobVerdict({ ...noClass, boundary: bare }).confirmed, false)
  })

  it('Audit 12 TP: an external readback_served full-read off an attested-private base confirms', () => {
    const input = externalReadback(true)
    assert.equal(tierOf(input), 'response_secret_readback', causalOobVerdict(input).reasonCode)
  })

  it('FP: the same attested-private full-read a privileged or unattested writer configured rejects', () => {
    for (const [writer, reasonCode] of [
      ['admin', 'oob_internal_writer_privileged'],
      ['owner', 'oob_internal_writer_privileged'],
      [null, 'oob_internal_writer_unattested'],
    ] as const)
      assert.deepEqual(causalOobVerdict(externalReadback(true, writer)), {
        confirmed: false,
        reasonCode,
      })
  })

  it('a gated Tier A readback without the echo stays a soft miss (the blind tier decides)', () => {
    const input = twin()
    const quiet: OobCustodyInput = {
      ...input,
      boundary: { ...input.boundary!, probeResponseBody: '{"ok":true,"preview":null}' },
    }
    // The legacy twin sent its control after the probe: the blind tier rejects with exactly that causal delta.
    assert.ok(oobBoundaryPinCausalDelta(quiet))
    assert.equal(oobBoundaryPinCode(quiet), oobBoundaryPinCausalDelta(quiet))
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
