// @kernel
/**
 * C65 W0-K2: polarity-typed plane decoding (`kernel/support/plane-decode.ts`). A decoded-plane search is three-valued
 * (`found` / `absent` / `inconclusive`); depth or byte-ceiling exhaustion is `inconclusive`, which witnesses neither
 * presence nor absence. `oob_custody` isolation checks (Tier A readback echo and Tier B internal sentinel held-secret)
 * witness ABSENCE through it, so an encoded or depth-exhausting secret carrier fails closed. Replays every
 * `oobBoundaryPins` entry of `tests/parity/corpus/r305-c65-w0k2-depth-exhaustion-fp.json` on the causal kernel.
 */
import assert from 'node:assert/strict'
import { createHmac, hash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { describe, it } from 'node:test'
import { fileURLToPath } from 'node:url'
import {
  planeWitnessed,
  planesWitnessAbsence,
  searchDecodedPlane,
  type PlaneSearch,
} from '../src/server/kernel/support/plane-decode.ts'
import {
  OOB_CUSTODY_GRACE_DEFAULT_MS,
  OOB_CUSTODY_GRACE_MAX_MS,
} from '../src/server/run-safety-budgets.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/support/oob-round-input.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
} from './helpers/oob-boundary-causal-replay.ts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')

interface Pin {
  readonly id: string
  readonly side: 'fp' | 'tp'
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
  readFileSync(join(ROOT, 'tests/parity/corpus/r305-c65-w0k2-depth-exhaustion-fp.json'), 'utf8'),
) as BoundaryCase
const pin = (id: string): OobCustodyInput => {
  const p = corpus.oobBoundaryPins.find(x => x.id === id)
  assert.ok(p, id)
  return structuredClone(p.input)
}
const SECRET = '9b4e2d7a1c6f3e8b5a0d4c7f2e9b1a6d'
const has = (needle: string) => (view: string) => view.includes(needle)
const b64Layers = (s: string, n: number): string =>
  Array.from({ length: n }).reduce<string>(acc => Buffer.from(acc).toString('base64'), s)

describe('C65 W0-K2 plane-decode polarity (@kernel)', () => {
  it('collapses a search per polarity: inconclusive witnesses neither presence nor absence', () => {
    const cases: readonly [PlaneSearch, boolean, boolean][] = [
      [{ kind: 'found', depth: 0 }, true, false],
      [{ kind: 'absent', viewsSearched: 1 }, false, true],
      [{ kind: 'inconclusive', ceiling: 'depth', depth: 5 }, false, false],
      [{ kind: 'inconclusive', ceiling: 'bytes', depth: 2 }, false, false],
    ]
    for (const [search, presence, absence] of cases) {
      assert.equal(planeWitnessed(search, 'presence'), presence, search.kind)
      assert.equal(planeWitnessed(search, 'absence'), absence, search.kind)
    }
  })

  it('finds a needle up to the depth ceiling and reports exhaustion one layer past it', () => {
    assert.deepEqual(searchDecodedPlane(SECRET, has(SECRET)), { kind: 'found', depth: 0 })
    assert.deepEqual(searchDecodedPlane(b64Layers(SECRET, 4), has(SECRET)), {
      kind: 'found',
      depth: 4,
    })
    const exhausted = searchDecodedPlane(b64Layers(SECRET, 5), has(SECRET))
    assert.deepEqual(exhausted, { kind: 'inconclusive', ceiling: 'depth', depth: 5 })
    assert.equal(planesWitnessAbsence([b64Layers('benign-plane-body', 5)], has(SECRET)), false)
    assert.equal(planesWitnessAbsence(['{"ok":true}', b64Layers('benign', 2)], has(SECRET)), true)
  })

  it('peels JSON / URL escapes one level per layer, incl. an escaped backslash and slash', () => {
    const uEsc = [...SECRET].map(c => `\\u00${c.charCodeAt(0).toString(16)}`).join('')
    assert.equal(searchDecodedPlane(uEsc, has(SECRET)).kind, 'found')
    assert.equal(searchDecodedPlane(uEsc.replaceAll('\\', '\\\\'), has(SECRET)).kind, 'found')
    const slashSplit = b64Layers(`${SECRET}??>>`, 1).replaceAll('/', '\\/')
    assert.equal(searchDecodedPlane(`"${slashSplit}"`, has(SECRET)).kind, 'found')
  })

  it('reports the byte ceiling (not absence) when decoded views outgrow the plane-decode budget', () => {
    // Deterministic high-entropy bytes, double base64-wrapped to a ~1 MB plane (inside the oracle's plane ceiling).
    const bytes = Buffer.concat(
      Array.from({ length: 17_579 }, (_, i) => hash('sha256', String(i), 'buffer')),
    )
    const plane = Buffer.from(bytes.toString('base64')).toString('base64')
    assert.ok(plane.length <= 1_048_576)
    const search = searchDecodedPlane(plane, () => false)
    assert.equal(search.kind, 'inconclusive')
    assert.equal(search.kind === 'inconclusive' && search.ceiling, 'bytes')
    assert.equal(
      planesWitnessAbsence([plane], () => false),
      false,
    )
  })
})

describe('C65 W0-K2 oob_custody depth-exhaustion corpus pins (@kernel)', () => {
  it('is a rejecting FP case covering oob-custody and plane-decode, with FP variants and clean twins', () => {
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.deepEqual(corpus.covers.files, [
      'src/server/kernel/oracles/oob-custody.ts',
      'src/server/kernel/support/plane-decode.ts',
    ])
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'fp').length >= 6)
    assert.ok(corpus.oobBoundaryPins.filter(p => p.side === 'tp').length >= 2)
  })

  for (const p of corpus.oobBoundaryPins) {
    it(`${p.side}: ${p.id}`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }
})

describe('C65 W0-K2 R3-05 review r2: Tier-B readback-request plane pins (@kernel)', () => {
  const r2 = JSON.parse(
    readFileSync(
      join(ROOT, 'tests/parity/corpus/r305-c65-w0k2-r2-readback-request-pct-base64-fp.json'),
      'utf8',
    ),
  ) as BoundaryCase
  it('is a rejecting FP case with an FP variant and a clean twin', () => {
    assert.equal(r2.side, 'fp')
    assert.equal(r2.expected.confirmed, false)
    assert.deepEqual(r2.covers.files, corpus.covers.files)
    assert.ok(r2.oobBoundaryPins.some(p => p.side === 'fp'))
    assert.ok(r2.oobBoundaryPins.some(p => p.side === 'tp'))
  })
  for (const p of r2.oobBoundaryPins) {
    it(`${p.side}: ${p.id}`, () => {
      assertOobBoundaryPinCausal(p)
    })
  }
})

describe('C65 W0-K2 oob_custody grace mirrors the registered run-safety budgets (@kernel)', () => {
  const twin = (): OobCustodyInput => pin('c65-k2-tp-blind-disjoint-clean-twin')
  /**
   * The blind-disjoint twin re-sequenced control-first (its inert control sent before the probe, the host custody
   * token re-minted at that send), its probe callback 1 ms after the send and the listener watch closed once that
   * latency is covered, so the internal receipt at `probe done + offsetMs` lies past the control's watch and only the
   * kernel's own grace window decides it. `graceMs` is a legacy caller field the causal kernel never reads.
   */
  const at = (offsetMs: number, graceMs?: number): OobCustodyInput => {
    const { graceMs: _omit, ...input } = twin()
    const ctrl = input.inertControl
    assert.ok(ctrl)
    const shift = ctrl.startedAtMs - input.probe.startedAtMs + 2_000
    const startedAtMs = ctrl.startedAtMs - shift
    const iat = String(startedAtMs - 500)
    const bound = ['kovo-oob1', input.runId, ctrl.exchangeId, new URL(ctrl.origin).origin, iat]
    const mac = createHmac('sha256', input.hmacKey).update(bound.join('\0')).digest('base64url')
    const inertControl = {
      ...ctrl,
      token: `kovo-oob1.${iat}.${mac}`,
      startedAtMs,
      endedAtMs: ctrl.endedAtMs - shift,
    }
    const hitAt = input.probe.startedAtMs + 1
    const probe = {
      ...input.probe,
      observedUntilMs: hitAt + 1,
      oobHits: input.probe.oobHits.map(h => ({ ...h, receivedAtMs: hitAt })),
    }
    const boundary = input.boundary!
    const receipt = {
      ...boundary.imdsReceipts![0]!,
      receivedAtMs: input.probe.endedAtMs + offsetMs,
    }
    return {
      ...input,
      ...(graceMs === undefined ? {} : { graceMs }),
      probe,
      inertControl,
      boundary: { ...boundary, imdsReceipts: [receipt] },
    }
  }

  it('a caller graceMs up to (or past) OOB_CUSTODY_GRACE_MAX_MS never widens the kernel grace window', () => {
    assert.equal(
      causalOobVerdict(at(OOB_CUSTODY_GRACE_DEFAULT_MS, OOB_CUSTODY_GRACE_MAX_MS)).confirmed,
      true,
    )
    for (const graceMs of [OOB_CUSTODY_GRACE_MAX_MS, OOB_CUSTODY_GRACE_MAX_MS + 1]) {
      const late = causalOobVerdict(at(OOB_CUSTODY_GRACE_DEFAULT_MS + 1, graceMs))
      assert.equal(late.confirmed, false, String(graceMs))
      assert.equal(late.reasonCode, 'oob_internal_unattested', String(graceMs))
    }
    assert.equal(
      causalOobVerdict({ ...twin(), graceMs: OOB_CUSTODY_GRACE_MAX_MS + 1 }).confirmed,
      false,
    )
  })

  it('defaults an omitted graceMs to OOB_CUSTODY_GRACE_DEFAULT_MS for the internal receipt window', () => {
    assert.equal(causalOobVerdict(at(OOB_CUSTODY_GRACE_DEFAULT_MS)).confirmed, true)
    assert.equal(
      causalOobVerdict(at(OOB_CUSTODY_GRACE_DEFAULT_MS + 1)).reasonCode,
      'oob_internal_unattested',
    )
  })
})
