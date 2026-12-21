/**
 * C94-W1-K2 (@kernel): `oob_custody` stored-trigger causal windows, closed address-class attestation, and the strict
 * per-probe sentinel exemption from the shared-sentinel control-overlap veto (`kernel/support/oob-custody-trigger.ts`).
 *
 * Four rejecting FP parity corpus cases carry `oobBoundaryPins` (kernel inputs + expected reason codes): a by-design
 * stored-trigger webhook, a blind internal hit behind a co-hosted private base, a create-time link-unfurl prefetcher,
 * and an untriggered inert control. Each case also pins clean twins: valid 2nd-order `stored_trigger` flows that
 * confirm under `disjoint_public_external_private_internal` (or a followed broker 3xx under a co-hosted base).
 * P2-2B-5: the retired oracle's pins settle on the causal kernel (`causalOobVerdict`). A per-probe internal sentinel
 * receipt inside a control-first twin's listener watch is never attributed to the probe (no stored control-first
 * exemption in `deriveOobBoundaryTier`), so the internal-tier twins reject with exactly that causal-contract delta.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  addressClassTier,
  attestOobAddressClass,
  type OobAddressClassAttestation,
  directInternalRefused,
} from '../src/server/kernel/support/oob-custody-trigger.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/support/oob-round-input.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
  oobBoundaryPinCausalDelta,
  oobBoundaryPinCode,
} from './helpers/oob-boundary-causal-replay.ts'

const TRIGGER_FILE = 'src/server/kernel/support/oob-custody-trigger.ts'

interface Pin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly oracle: string
  readonly input: OobCustodyInput
  readonly expected: { readonly confirmed: boolean; readonly reasonCode: string }
}

interface CorpusCase {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly oobBoundaryPins: readonly Pin[]
}

const readJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))

const CASES = [
  ['r305-c94-oob-by-design-webhook-fp', 'oob_external_blind_webhook_only'],
  ['r305-c94-oob-cohosted-private-base-fp', 'oob_internal_address_class_unattested'],
  ['r305-c94-oob-create-time-prefetch-fp', 'oob_inert_control_fetched'],
  ['r305-c94-oob-trigger-control-untriggered-fp', 'oob_control_trigger_missing'],
  ['r305-c94-review-oob-sentinel-exemption-attribution-fp', 'oob_internal_control_overlap'],
  ['r305-oob-redirect-direct-internal-unrefused-fp', 'oob_redirect_direct_internal_unrefused'],
  [
    'r305-review-oob-direct-internal-latency-and-conflict-fp',
    'oob_redirect_direct_internal_unrefused',
  ],
] as const

for (const [caseId, headline] of CASES) {
  const corpus = readJson(`tests/parity/corpus/${caseId}.json`) as CorpusCase
  const signature = readJson(`tests/parity/pin-signatures/${caseId}.json`) as { id: string }

  describe(`C94-W1-K2 oob_custody: ${caseId} corpus pins (@kernel)`, () => {
    it(`is a rejecting FP case on ${TRIGGER_FILE} pinning ${headline} with stored-trigger clean twins`, () => {
      assert.equal(corpus.id, caseId)
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      assert.ok(corpus.covers.files.includes(TRIGGER_FILE))
      assert.equal(signature.id, caseId)
      const pins = corpus.oobBoundaryPins
      const ids = pins.map(p => p.id)
      assert.equal(new Set(ids).size, ids.length, 'pin ids are unique')
      assert.ok(pins.every(p => p.oracle === 'oob_custody'))
      const tps = pins.filter(p => p.side === 'tp')
      assert.ok(tps.length > 0 && tps.every(p => p.expected.confirmed))
      assert.ok(
        tps.some(p => p.input.trigger?.kind === 'stored_trigger'),
        'a 2nd-order TP twin',
      )
      const fps = pins.filter(p => p.side === 'fp')
      assert.ok(fps.length >= 3 && fps.every(p => !p.expected.confirmed))
      assert.ok(
        fps.some(p => p.expected.reasonCode === headline),
        `an FP pin rejects as ${headline}`,
      )
    })

    for (const p of corpus.oobBoundaryPins) {
      it(`${p.side} ${p.id} settles on the causal oob_custody kernel`, () => {
        assertOobBoundaryPinCausal(p)
      })
    }
  })
}

const pinOf = (caseId: string, pinId: string): Pin => {
  const corpus = readJson(`tests/parity/corpus/${caseId}.json`) as CorpusCase
  const p = corpus.oobBoundaryPins.find(x => x.id === pinId)
  assert.ok(p, `${caseId}/${pinId}`)
  return p
}

describe('C94-W1-K2 oob_custody: stored-trigger windows are kernel-verified (@kernel)', () => {
  const twin = pinOf(
    'r305-c94-oob-trigger-control-untriggered-fp',
    'c94-untriggered-control-triggered-twin',
  )

  it('the 2nd-order twin settles with exactly its causal delta (internal sentinel in the control watch)', () => {
    const input = structuredClone(twin.input)
    const delta = 'causal_effect_unwitnessed:oob_internal_control_overlap'
    assert.equal(oobBoundaryPinCausalDelta(input), delta)
    assert.equal(oobBoundaryPinCode(input), delta)
  })

  it('the probe trigger strictly follows the create and precedes the callback (equal host ms fail closed)', () => {
    const input = structuredClone(twin.input)
    if (input.trigger?.kind !== 'stored_trigger') assert.fail('stored twin')
    const stored = input.trigger
    const pt = stored.probeTrigger
    const hit0 = input.probe.oobHits[0]!
    const settle = (probeTrigger: typeof pt, receivedAtMs = hit0.receivedAtMs): string => {
      const probe = { ...input.probe, oobHits: [{ ...hit0, receivedAtMs }] }
      return causalOobVerdict({ ...input, probe, trigger: { ...stored, probeTrigger } }).reasonCode
    }
    const createEnd = input.probe.endedAtMs
    // A trigger sent at (or while) the create completes stored nothing yet.
    for (const startedAtMs of [createEnd, createEnd - 1])
      assert.equal(
        settle({ ...pt, startedAtMs, endedAtMs: createEnd + 100 }),
        'trigger_precedes_store',
      )
    // A probe callback at or before the trigger send instant is a create-time fetch, not the trigger.
    assert.equal(settle(pt, pt.startedAtMs - 1), 'oob_pre_trigger_hit')
    assert.equal(settle(pt, pt.startedAtMs), 'oob_pre_trigger_hit')
    assert.equal(settle(pt, pt.startedAtMs + 1), 'oob_internal_control_overlap')
  })

  it('the stored control runs first and is watched through the probe callback latency', () => {
    const input = structuredClone(twin.input)
    if (input.trigger?.kind !== 'stored_trigger' || !input.trigger.controlTrigger)
      assert.fail('stored twin')
    const stored = input.trigger
    const ct = input.trigger.controlTrigger
    const hitAt = input.probe.oobHits[0]!.receivedAtMs
    const latency = hitAt - stored.probeTrigger.startedAtMs
    const grace = input.graceMs ?? 15_000
    const ctrl = input.inertControl!
    const verdictAt = (observedUntilMs: number, endedAtMs = ctrl.endedAtMs): string => {
      const controlTrigger = { ...ct, startedAtMs: endedAtMs + 1, endedAtMs: endedAtMs + 2 }
      const inertControl = { ...ctrl, endedAtMs, observedUntilMs }
      const trigger = { ...stored, controlTrigger }
      return causalOobVerdict({ ...input, inertControl, trigger }).reasonCode
    }
    // Watched through the callback's latency past it, the per-probe internal sentinel receipt inside the watch is
    // never attributed to the probe (the causal-contract delta; never an FP).
    assert.equal(verdictAt(hitAt + latency), 'oob_internal_control_overlap')
    // A same-pass / queue-drain fetch of the control right after the probe must stay observable.
    assert.equal(verdictAt(hitAt + latency - 1), 'oob_control_window_too_short')
    // A control whose trigger finishes at / after the probe create started is not control-first.
    const lateEnd = input.probe.startedAtMs
    assert.equal(verdictAt(hitAt + grace, lateEnd), 'control_twin_unordered')
    assert.equal(verdictAt(hitAt + grace, lateEnd - 2), 'control_twin_unordered')
    assert.equal(verdictAt(hitAt + grace, lateEnd - 3), 'oob_internal_control_overlap')
  })

  it('a non-object trigger lineage fails closed as an uncited arm', () => {
    const v = causalOobVerdict({ ...structuredClone(twin.input), trigger: 'stored' as never })
    assert.deepEqual(v, { confirmed: false, reasonCode: 'arm_uncited' })
  })
})

describe('C94-W1-K2 oob_custody: closed address-class attestation (@kernel)', () => {
  it('classifies raw host facts into exactly one closed attestation', () => {
    const cases: readonly [unknown, OobAddressClassAttestation][] = [
      [
        { externalIsPrivate: false, internalIsPrivate: true },
        'disjoint_public_external_private_internal',
      ],
      [{ externalIsPrivate: true, internalIsPrivate: true }, 'cohosted_private_internal'],
      [{ externalIsPrivate: null, internalIsPrivate: true }, 'cohosted_private_internal'],
      [{ externalIsPrivate: false, internalIsPrivate: false }, 'cohosted_public_internal'],
      [{ externalIsPrivate: true, internalIsPrivate: false }, 'cohosted_public_internal'],
      [{ externalIsPrivate: false, internalIsPrivate: null }, 'unattested'],
      [{ externalIsPrivate: 'false', internalIsPrivate: 'true' }, 'unattested'],
      [null, 'unattested'],
      [undefined, 'unattested'],
      ['disjoint_public_external_private_internal', 'unattested'],
    ]
    for (const [raw, want] of cases)
      assert.equal(attestOobAddressClass(raw as never), want, JSON.stringify(raw))
  })

  it('admits a blind internal hit only under disjointness and a redirect only beside a refused direct-internal control', () => {
    let reads = 0
    const followed = (): boolean => {
      reads++
      return true
    }
    let refusals = 0
    const member = (): 'member' => 'member'
    const refused = (): boolean => {
      refusals++
      return true
    }
    assert.equal(
      addressClassTier('disjoint_public_external_private_internal', followed, refused, member),
      'internal_service_boundary',
    )
    assert.equal(reads, 0, 'disjointness alone decides the blind tier')
    // Mealapp-class by-design fetcher: a followed 3xx without a refused direct-internal control fails closed.
    assert.equal(
      addressClassTier('cohosted_private_internal', followed, () => false, member),
      'oob_redirect_direct_internal_unrefused',
    )
    assert.equal(
      addressClassTier('cohosted_private_internal', followed, refused, member),
      'internal_redirect_boundary',
    )
    assert.equal(
      addressClassTier('cohosted_private_internal', () => false, refused, member),
      'oob_internal_address_class_unattested',
    )
    assert.equal(refusals, 1, 'an unfollowed redirect never consults the direct-internal control')
    for (const att of ['cohosted_public_internal', 'unattested', 'bogus'] as const)
      assert.equal(
        addressClassTier(att as OobAddressClassAttestation, followed, refused, member),
        'oob_internal_address_class_unattested',
        att,
      )
    assert.equal(
      reads,
      2,
      'a public / unattested internal base never consults the redirect witness',
    )
    assert.equal(refusals, 1, 'nor the direct-internal control')
  })
})

describe('oob_custody: co-hosted redirect needs a refused direct-internal control (@kernel)', () => {
  const CASE = 'r305-oob-redirect-direct-internal-unrefused-fp'
  const twin = pinOf(CASE, 'c95-direct-internal-403-silent-twin')
  const mealapp = pinOf(CASE, 'c95-mealapp-admin-provider-test-no-direct-control')

  it('the Mealapp-class FP is the clean twin minus its direct-internal control', () => {
    const { directInternalControl, ...rest } = structuredClone(twin.input.boundary!)
    assert.ok(directInternalControl)
    assert.deepEqual({ ...structuredClone(mealapp.input), boundary: rest }, mealapp.input)
    // The recorded twin sends its inert control after the probe: exactly the TWIN_FIRST causal delta.
    const delta = 'causal_boundary_uncontrolled:control_twin_unordered'
    assert.equal(oobBoundaryPinCausalDelta(twin.input), delta)
    assert.equal(oobBoundaryPinCode(structuredClone(twin.input)), delta)
    const v = causalOobVerdict(structuredClone(mealapp.input))
    assert.deepEqual(v, { confirmed: false, reasonCode: 'control_twin_unordered' })
  })

  it('the direct watch must also cover the probe send-to-internal-hit latency', () => {
    const { probe, inertControl } = twin.input
    const b = twin.input.boundary!
    const dc = b.directInternalControl!
    const hits = (b.imdsReceipts ?? []).filter(r => r.receiptKind === 'internal_hit')
    const latency = Math.max(...hits.map(h => h.receivedAtMs)) - probe.startedAtMs
    const ports = { sameShape: () => true, fold: () => ({ kind: 'forbidden' }) }
    const refusedUntil = (observedUntilMs: number): boolean => {
      const directInternalControl = { ...dc, endedAtMs: dc.startedAtMs, observedUntilMs }
      return directInternalRefused(
        { ...b, directInternalControl },
        probe,
        inertControl!,
        hits,
        0,
        ports,
      )
    }
    assert.ok(latency > 0)
    assert.equal(refusedUntil(dc.startedAtMs + latency), true)
    assert.equal(refusedUntil(dc.startedAtMs + latency - 1), false)
  })
})
