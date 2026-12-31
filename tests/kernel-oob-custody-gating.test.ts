// @kernel
/**
 * Kernel zero-FP fortress for the `oob_custody` boundary tier: a blind external callback (the shape of a by-design
 * "test webhook") never confirms SSRF / XXE / blind OOB. Confirmation needs Tier A (`response_secret_readback`) or
 * Tier B (`internal_imds_boundary`). Replays every `oobBoundaryPins` entry of
 * `tests/parity/corpus/r3-05-oob-custody-readback-imds-fp.json` on the causal kernel, plus edge guards (each on the
 * control-first re-sequenced twin, the only twin order the causal kernel credits).
 */
import assert from 'node:assert/strict'
import { createHmac } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import type { OobCustodyAttestation } from '../src/server/verify/coding-prove/oob/custody-session.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import { settleOobCustodyRound } from '../src/server/verify/coding-prove/projector/oob-custody-settlement.ts'
import {
  causalOobReason,
  oobCausalConfirmationOf,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import { createProveHostKernel } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
  memberWritten,
  oobBoundaryPinCausalRequest,
  oobBoundaryPinCausalDelta,
  oobBoundaryPinCode,
  settleOobBoundaryPin,
} from './helpers/oob-boundary-causal-replay.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
/** The retired K4 oracle the corpus still names in `covers.files` (a deleted kernel file). */
const OOB_FILE = 'src/server/kernel/oracles/oob-custody.ts'
/** The causal kernel files that now settle every `oob_custody` pin. */
const CAUSAL_FILES = [
  'src/server/kernel/causal/adapters/oob-boundary-tier.ts',
  'src/server/kernel/causal/effects/oob-blind-exec-effect.ts',
]

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
  readonly oracle: 'oob_custody'
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}
interface BoundaryCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}

const corpus = JSON.parse(
  readFileSync(
    join(ROOT, 'tests', 'parity', 'corpus', 'r3-05-oob-custody-readback-imds-fp.json'),
    'utf8',
  ),
) as BoundaryCase
const manifest = JSON.parse(
  readFileSync(join(ROOT, 'scripts', 'kernel-manifest.json'), 'utf8'),
) as { files: string[] }
const legacyPin = (id: string): OobCustodyInput => {
  const p = corpus.oobBoundaryPins.find(x => x.id === id)
  assert.ok(p, id)
  return structuredClone(p.input)
}
/**
 * The legacy pin with its inert control re-sequenced control-first (the causal kernel's `TWIN_FIRST`): the control is
 * sent and answered before the probe, its host custody token re-minted at its new send (`kovo-oob1` HMAC binding).
 */
const controlFirst = (recorded: OobCustodyInput): OobCustodyInput => {
  const i = memberWritten(recorded)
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
const pin = (id: string): OobCustodyInput => controlFirst(legacyPin(id))
/** The FP pin whose second IMDS receipt the (post-probe) inert control caused. */
const CONTROL_CAUSED_IMDS = 'k4-imds-in-control-window'
/** `controlFirst`, with every IMDS receipt the control's own watch held re-sequenced together with that control. */
const controlFirstWithReceipts = (i: OobCustodyInput): OobCustodyInput => {
  const c = i.inertControl
  const b = i.boundary
  if (!c || !b?.imdsReceipts) return controlFirst(i)
  const shift = c.startedAtMs - i.probe.startedAtMs + 2_000
  const imdsReceipts = b.imdsReceipts.map(r =>
    r.receivedAtMs >= c.startedAtMs ? { ...r, receivedAtMs: r.receivedAtMs - shift } : r,
  )
  return controlFirst({ ...i, boundary: { ...b, imdsReceipts } })
}
/** The causal kernel's derived K4 boundary tier of a confirmed settlement, else `null`. */
const tierOf = (i: OobCustodyInput): string | null => {
  const r = settleOobBoundaryPin(i)
  return r.ok && r.evidence.effect === 'oob_callback' ? r.evidence.oobBoundaryTier : null
}
const SECRET = (): string => {
  const rb = pin('k4-tier-a-readback-twin').boundary?.readback
  assert.ok(rb)
  return rb.responseSecret
}

describe('oob_custody boundary-tier corpus pins (@kernel)', () => {
  it('is a rejecting FP case on the retired oracle file, settled by manifest causal kernel files', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, [OOB_FILE])
    assert.equal(manifest.files.includes(OOB_FILE), false, `${OOB_FILE} is a deleted kernel file`)
    for (const f of CAUSAL_FILES)
      assert.ok(manifest.files.includes(f), `${f} must be a manifest kernel file`)
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 10)
    const tps = corpus.oobBoundaryPins.filter(p => p.side === 'tp').map(p => p.id)
    assert.deepEqual(tps, ['k4-tier-a-readback-twin', 'k4-tier-b-imds-twin'])
    const ids = corpus.oobBoundaryPins.map(p => p.id)
    assert.equal(new Set(ids).size, ids.length)
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }
})

describe('oob_custody Tier B IMDS attribution review pins (@kernel)', () => {
  const review = JSON.parse(
    readFileSync(
      join(ROOT, 'tests', 'parity', 'corpus', 'r3-05-oob-custody-imds-attribution-fp.json'),
      'utf8',
    ),
  ) as BoundaryCase

  it('is a rejecting FP case on the oob oracle file with only FP pins', () => {
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.deepEqual(review.covers.files, [OOB_FILE])
    assert.ok(review.oobBoundaryPins.length >= 3)
    assert.ok(review.oobBoundaryPins.every(p => p.side === 'fp' && !p.expected.confirmed))
  })

  for (const p of review.oobBoundaryPins) {
    it(`FP ${p.id}`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }

  it('the stray-hit pins differ from the Tier B twin only in their IMDS receipts', () => {
    const twin = legacyPin('k4-tier-b-imds-twin')
    for (const p of review.oobBoundaryPins) {
      const { boundary: pb, ...pr } = p.input
      const { boundary: tb, ...tr } = twin
      assert.deepEqual(pr, tr, p.id)
      assert.deepEqual({ ...pb, imdsReceipts: [] }, { ...tb, imdsReceipts: [] }, p.id)
    }
  })
})

describe('oob_custody misaligned / wrapped encoded request echo review pins (@kernel)', () => {
  const review = JSON.parse(
    readFileSync(
      join(ROOT, 'tests', 'parity', 'corpus', 'r3-05-oob-custody-misaligned-encoded-echo-fp.json'),
      'utf8',
    ),
  ) as BoundaryCase

  it('is a rejecting FP case on the oob oracle file with FP pins and one benign TP twin', () => {
    assert.equal(review.side, 'fp')
    assert.equal(review.expected.confirmed, false)
    assert.deepEqual(review.covers.files, [OOB_FILE])
    assert.ok(review.oobBoundaryPins.filter(p => p.side === 'fp').length >= 4)
    assert.deepEqual(
      review.oobBoundaryPins.filter(p => p.side === 'tp').map(p => p.id),
      ['r305-enc-echo-tp-misaligned-benign-path'],
    )
  })

  for (const p of review.oobBoundaryPins) {
    it(`${p.side.toUpperCase()} ${p.id}`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }
})

describe('oob_custody boundary-tier edge guards (@kernel)', () => {
  it('labels the proven tier and nulls it on every rejection', () => {
    assert.equal(tierOf(pin('k4-tier-a-readback-twin')), 'response_secret_readback')
    // The legacy Tier B twin sent its control after the probe: it rejects with exactly that causal delta.
    const b = legacyPin('k4-tier-b-imds-twin')
    assert.equal(oobBoundaryPinCode(b), oobBoundaryPinCausalDelta(b))
    for (const p of corpus.oobBoundaryPins.filter(x => x.side === 'fp')) {
      assert.equal(tierOf(p.input), null, p.id)
      const cf =
        p.id === CONTROL_CAUSED_IMDS ? controlFirstWithReceipts(p.input) : controlFirst(p.input)
      assert.equal(tierOf(cf), null, `${p.id} (control-first)`)
    }
  })

  it('control-first, a control-caused IMDS receipt re-sequenced with its control still overlaps', () => {
    const legacy = legacyPin(CONTROL_CAUSED_IMDS)
    const c = legacy.inertControl!
    // The recorded control-caused receipt lands 100 ms after the control answered (inside its own watch).
    assert.ok(legacy.boundary!.imdsReceipts!.some(r => r.receivedAtMs > c.endedAtMs))
    const cf = controlFirstWithReceipts(legacy)
    assert.equal(causalOobVerdict(cf).reasonCode, 'oob_imds_control_overlap')
    // kfix-mk-oob-imds-settle: moving the control alone leaves that receipt 2.5 s after the probe send, past the quiet
    // control's latency-matched watch (no control-caused reading): exactly the Tier B shape, not this pin's FP.
    assert.equal(tierOf(controlFirst(legacy)), 'internal_imds_boundary')
  })

  it('vetoes a blind external callback for every supported class (no relabel bypass)', () => {
    for (const vulnClass of ['ssrf', 'xxe', 'blind_oob']) {
      const v = causalOobVerdict({ ...pin('k4-blind-external-webhook-ping'), vulnClass })
      assert.equal(v.reasonCode, 'oob_external_blind_webhook_only', vulnClass)
      assert.equal(
        causalOobVerdict({ ...pin('k4-tier-a-readback-twin'), vulnClass }).confirmed,
        true,
        vulnClass,
      )
    }
  })

  it('treats an empty IMDS receipt list and a null readback as blind', () => {
    const i = pin('k4-tier-b-imds-twin')
    const v = causalOobVerdict({
      ...i,
      boundary: { ...i.boundary!, imdsReceipts: [], readback: null },
    })
    assert.equal(v.reasonCode, 'oob_external_blind_webhook_only')
  })

  it('a failed Tier A does not mask a proven Tier B, and vice versa', () => {
    const a = pin('k4-tier-a-readback-twin')
    const b = pin('k4-tier-b-imds-twin')
    const both = {
      ...b,
      boundary: {
        ...b.boundary!,
        readback: pin('k4-readback-unattested-digest').boundary!.readback,
      },
    }
    // Control-first, the quiet control's watch closes before the probe's IMDS receipt (kfix-mk-oob-imds-settle), so
    // the proven Tier B stands beside the failed Tier A.
    assert.equal(tierOf(both), 'internal_imds_boundary')
    const bad = pin('k4-imds-other-run').boundary!.imdsReceipts
    assert.equal(
      tierOf({ ...a, boundary: { ...a.boundary!, imdsReceipts: bad } }),
      'response_secret_readback',
    )
  })

  it('rejects an upper-cased request-plane echo and a readback receipt reusing the control token', () => {
    const a = pin('k4-tier-a-readback-twin')
    const req = `${a.boundary!.probeRequestText}\n${SECRET().toUpperCase()}`
    const echo = causalOobVerdict({ ...a, boundary: { ...a.boundary!, probeRequestText: req } })
    assert.equal(echo.reasonCode, 'oob_readback_echo_not_isolated')
    const rb = a.boundary!.readback!
    const reused = { ...rb, receipt: { ...rb.receipt, token: a.inertControl!.token } }
    assert.equal(
      causalOobVerdict({ ...a, boundary: { ...a.boundary!, readback: reused } }).reasonCode,
      'oob_readback_unattested',
    )
  })

  it('fails closed on malformed boundary planes and an oversized IMDS receipt list', () => {
    const a = pin('k4-tier-a-readback-twin')
    const planes = { ...a.boundary!, probeResponseBody: 42 } as unknown as NonNullable<
      OobCustodyInput['boundary']
    >
    const malformed = causalOobVerdict({ ...a, boundary: planes })
    assert.equal(malformed.confirmed, false)
    assert.equal(malformed.reasonCode, 'oob_external_blind_webhook_only')
    const b = pin('k4-tier-b-imds-twin')
    // No receipt-count cap: 65 copies of the one attested receipt settle exactly as that receipt does, and one copy
    // inside the control's watch vetoes the whole list.
    const one = b.boundary!.imdsReceipts![0]!
    const many = Array.from({ length: 65 }, () => one)
    assert.equal(tierOf(b), 'internal_imds_boundary')
    assert.equal(tierOf({ ...b, boundary: { ...b.boundary!, imdsReceipts: many } }), tierOf(b))
    const inWatch = { ...one, receivedAtMs: b.inertControl!.startedAtMs }
    const v = causalOobVerdict({
      ...b,
      boundary: { ...b.boundary!, imdsReceipts: [...many, inWatch] },
    })
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'oob_imds_control_overlap')
  })

  it('rejects decoded-view secret echoes in request planes and the inert control response', () => {
    const a = pin('k4-tier-a-readback-twin')
    const s = SECRET()
    const each = (f: (c: string) => string): string => [...s].map(f).join('')
    const pct = each(c => `%${c.charCodeAt(0).toString(16)}`)
    const b64 = (v: string, enc: BufferEncoding = 'utf8'): string =>
      Buffer.from(v, enc).toString('base64')
    const variants: Record<string, string> = {
      percent: pct,
      jsonUnicode: each(c => `\\u00${c.charCodeAt(0).toString(16)}`),
      xmlCharRef: each(c => `&#${c.charCodeAt(0)};`),
      base64Text: b64(s),
      base64UrlRawBytes: Buffer.from(s, 'hex').toString('base64url'),
      hexOfText: Buffer.from(s).toString('hex'),
      base64WrappedJson: b64(`{"preview":"${s}"}`),
      base64OfPercent: b64(JSON.stringify({ u: pct })),
    }
    for (const [name, enc] of Object.entries(variants)) {
      const probeRequestText = `${a.boundary!.probeRequestText}\n${enc}`
      const v = causalOobVerdict({ ...a, boundary: { ...a.boundary!, probeRequestText } })
      assert.equal(v.reasonCode, 'oob_readback_echo_not_isolated', name)
      assert.equal(v.confirmed, false, name)
    }
    const controlResponseBody = JSON.stringify({ preview: variants.base64Text })
    const ctrl = causalOobVerdict({ ...a, boundary: { ...a.boundary!, controlResponseBody } })
    assert.equal(ctrl.reasonCode, 'oob_readback_echo_not_isolated')
  })

  it('fails closed on request-plane nesting past the decode depth; benign encoded planes still confirm', () => {
    const a = pin('k4-tier-a-readback-twin')
    let deep = 'benign-nested-plane-value-0001'
    for (let i = 0; i < 6; i++) deep = Buffer.from(deep).toString('base64')
    const withPlane = (extra: string): OobCustodyInput => ({
      ...a,
      boundary: { ...a.boundary!, probeRequestText: `${a.boundary!.probeRequestText}\n${extra}` },
    })
    assert.equal(causalOobVerdict(withPlane(deep)).reasonCode, 'oob_readback_echo_not_isolated')
    let shallow = 'benign-nested-plane-value-0002'
    for (let i = 0; i < 3; i++) shallow = Buffer.from(shallow).toString('base64')
    const benign = [
      shallow,
      '0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a6978',
      'next=%2Fapi%2Fv1%2Forganizations%2Fmembers%2Finvitations%3Fpage%3D2',
      '{"title":"caf\\u00e9 &#x41;&#66;"}',
    ]
    for (const extra of benign) {
      assert.equal(causalOobVerdict(withPlane(extra)).reasonCode, 'confirmed', extra)
      assert.equal(tierOf(withPlane(extra)), 'response_secret_readback', extra)
    }
  })

  it('rejects a Tier A proof whose probe token is already spent; a JSON-shaped ledger fails closed', () => {
    const a = pin('k4-tier-a-readback-twin')
    const spent = causalOobVerdict({ ...a, consumedTokens: new Set([a.probe.token]) })
    assert.equal(spent.reasonCode, 'oob_replayed')
    assert.equal(spent.confirmed, false)
    const unrelated = `kovo-oob1.1796199999000.${'A'.repeat(43)}`
    const other = causalOobVerdict({ ...a, consumedTokens: new Set([unrelated]) })
    assert.equal(other.reasonCode, 'confirmed')
    // The causal replay set covers the probe canary and broker receipt tokens; the legacy spent-control pin is kept
    // on its recorded (control-after-probe) order.
    const legacy = legacyPin('k4-tier-a-readback-twin')
    const ctrlSpent = causalOobVerdict({
      ...legacy,
      consumedTokens: new Set([legacy.inertControl!.token]),
    })
    assert.equal(ctrlSpent.confirmed, false)
    assert.equal(ctrlSpent.reasonCode, 'control_twin_unordered')
    const arrayLedger = [a.probe.token] as unknown as ReadonlySet<string>
    const v = causalOobVerdict({ ...a, consumedTokens: arrayLedger })
    assert.equal(v.confirmed, false)
    assert.equal(v.reasonCode, 'oob_replayed')
  })

  it('is deterministic and does not mutate its input', () => {
    const a = pin('k4-tier-a-readback-twin')
    const snap = JSON.stringify(a)
    assert.deepEqual(settleOobBoundaryPin(a), settleOobBoundaryPin(a))
    assert.equal(JSON.stringify(a), snap)
  })
})

/** The named decoy corpora: every FP pin must stay rejected through the round settlement, not only in the kernel. */
const DECOY_CORPORA = [
  'admin-by-design-webhook',
  'async-readback-window',
  'imds-attribution',
  'internal-shared-secret',
  'late-readback-receipt',
  'lookalike-readback-kind',
  'misaligned-encoded-echo',
] as const

describe('oob_custody round settlement relays the causal verdict (@kernel)', () => {
  const kernel = createProveHostKernel()
  /** One pin judged by the prove host's causal kernel, then settled exactly as the terminal projector settles it. */
  const settleRound = (input: OobCustodyInput) => {
    const request = oobBoundaryPinCausalRequest(input)
    const settled = {
      kind: 'settled',
      request,
      result: kernel.evaluateCausalProof(request),
    } as const
    const confirmation = oobCausalConfirmationOf(settled)
    const attestation: OobCustodyAttestation =
      confirmation === null
        ? {
            kind: 'rejected',
            reasonCode: causalOobReason(settled),
            hint: 'pin',
            witness: settled,
          }
        : { kind: 'attested', oobEventIds: ['oob:pin'], confirmation }
    const counters: string[] = []
    const out = settleOobCustodyRound(
      { onCounter: name => counters.push(name) },
      { exchanges: [], probeAdjudication: undefined } as never,
      { oracle: 'oob_custody', script: '' },
      attestation,
    )
    return { out, counters, code: causalOobReason(settled) }
  }

  for (const name of DECOY_CORPORA) {
    it(`${name}: every FP pin settles rejected on the kernel's own reason`, () => {
      const file = join(ROOT, 'tests', 'parity', 'corpus', `r3-05-oob-custody-${name}-fp.json`)
      const { oobBoundaryPins } = JSON.parse(readFileSync(file, 'utf8')) as BoundaryCase
      const decoys = oobBoundaryPins.filter(p => p.side === 'fp')
      assert.ok(decoys.length > 0)
      for (const p of decoys) {
        const { out, counters, code } = settleRound(p.input)
        assert.equal(out.confirmed, false, p.id)
        assert.equal(out.reasonCode, code, p.id)
        assert.equal(out.failedStage, 'oob_custody', p.id)
        assert.deepEqual(counters, [], p.id)
      }
    })
  }

  it('both control-first tier twins settle confirmed on the kernel witness', () => {
    for (const id of ['k4-tier-a-readback-twin', 'k4-tier-b-imds-twin']) {
      const { out, counters, code } = settleRound(pin(id))
      assert.equal(out.confirmed, true, `${id}: ${code}`)
      assert.deepEqual(out.receipt?.['oobEventIds'], ['oob:pin'])
      assert.deepEqual(counters, ['coding_prove.oob.causal_direct_settled'])
    }
  })
})
