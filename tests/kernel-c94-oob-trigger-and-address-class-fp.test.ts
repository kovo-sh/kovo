/**
 * C94-W1-K2 (@kernel): `oob_custody` stored-trigger causal windows, closed address-class attestation, and the strict
 * per-probe sentinel exemption from the shared-sentinel control-overlap veto (`kernel/support/oob-custody-trigger.ts`).
 *
 * Four rejecting FP parity corpus cases carry `oobBoundaryPins` (kernel inputs + expected reason codes): a by-design
 * stored-trigger webhook, a blind internal hit behind a co-hosted private base, a create-time link-unfurl prefetcher,
 * and an untriggered inert control. Each case also pins clean twins: valid 2nd-order `stored_trigger` flows that
 * confirm under `disjoint_public_external_private_internal` (or a followed broker 3xx under a co-hosted base).
 * P2-2B-5: the retired oracle's pins settle on the causal kernel (`causalOobVerdict`). A stored round whose whole
 * control ran before the probe create attributes its per-probe internal sentinel to the probe, so the stored twins
 * confirm once their trigger hop (whose sender the legacy pin shape never recorded) replays as an attested member's.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, it } from 'node:test'
import {
  settleCausalProofRequest,
  type OobCustodyCausalRequest,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  addressClassTier,
  attestOobAddressClass,
  type OobAddressClassAttestation,
  directInternalRefused,
  sha256Hex,
} from '../src/server/kernel/support/oob-custody-trigger.ts'
import type { OobCustodyInput } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import {
  assertOobBoundaryPinCausal,
  causalOobVerdict,
  memberWritten,
  oobBoundaryPinCausalDelta,
  oobBoundaryPinCode,
  type OobBoundaryPinInput,
  settleOobBoundaryPin,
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

/** The pin with every arm it recorded no sender role for (the trigger hop included) replayed as a member's. */
const attested = (input: OobBoundaryPinInput): OobBoundaryPinInput => {
  const t = input.trigger
  const hop = t?.probeTrigger
  const trigger = t && hop ? { ...t, probeTrigger: { actorPrivilege: 'member', ...hop } } : t
  return memberWritten({ ...input, ...(trigger === undefined ? {} : { trigger }) })
}

describe('stored control-first exemption: per-probe internal sentinel attribution (@kernel)', () => {
  const REVIEW = 'r305-c94-review-oob-sentinel-exemption-attribution-fp'
  const twin = pinOf(REVIEW, 'c94-review-stored-control-first-twin')
  const OVERLAP = 'causal_effect_unwitnessed:oob_internal_control_overlap'

  it('c94-review-stored-control-first-twin confirms internal_service_boundary', () => {
    const v = settleOobBoundaryPin(attested(twin.input))
    assert.ok(v.ok, oobBoundaryPinCode(attested(twin.input)))
    assert.equal(
      v.evidence.effect === 'oob_callback' ? v.evidence.oobBoundaryTier : null,
      'internal_service_boundary',
    )
    assert.equal(oobBoundaryPinCausalDelta(attested(twin.input)), null)
  })

  it('an unattested or admin trigger hop still rejects at the writer gate', () => {
    const delta = 'causal_effect_unwitnessed:oob_internal_writer_unattested'
    assert.equal(oobBoundaryPinCausalDelta(twin.input), delta)
    assert.equal(oobBoundaryPinCode(twin.input), delta)
    const t = twin.input.trigger
    if (t?.kind !== 'stored_trigger') assert.fail('stored twin')
    const probeTrigger = { ...t.probeTrigger, actorPrivilege: 'admin' }
    assert.equal(
      oobBoundaryPinCode({ ...twin.input, trigger: { ...t, probeTrigger } }),
      'causal_effect_unwitnessed:oob_internal_writer_privileged',
    )
  })

  // A legacy FP pin often rejects first on a role it never recorded; attested, its own veto must hold.
  for (const [caseId] of CASES) {
    it(`${caseId}: every pin keeps its polarity with every sender attested`, () => {
      const corpus = readJson(`tests/parity/corpus/${caseId}.json`) as CorpusCase
      for (const p of corpus.oobBoundaryPins) {
        const code = oobBoundaryPinCode(attested(p.input))
        if (p.side === 'fp') assert.notEqual(code, 'confirmed', p.id)
        else assert.equal(code, oobBoundaryPinCausalDelta(attested(p.input)) ?? 'confirmed', p.id)
      }
    })
  }

  it('attested FP twins reject at the attribution veto itself', () => {
    const PREFETCH = 'r305-c94-oob-create-time-prefetch-fp'
    const COHOSTED = 'r305-c94-oob-cohosted-private-base-fp'
    for (const [caseId, id] of [
      // The control's stored write (not its trigger hop) echoes the live token, raw or hex-encoded.
      [REVIEW, 'c94-review-stored-live-token-in-control-response'],
      [COHOSTED, 'c94-review4-stored-exempt-live-token-hex-in-control-response'],
      [REVIEW, 'c94-review-stored-non-printable-sentinel'],
      [COHOSTED, 'c94-review4-stored-exempt-tcp-only-live-callback'],
      // The control watch closes before the callback's full grace: silence is unproven (55_049 is 1 ms short).
      [PREFETCH, 'c94-prefetch-control-watch-short-of-grace'],
      [PREFETCH, 'c94-prefetch-control-watch-short-of-callback-grace'],
    ] as const)
      assert.equal(oobBoundaryPinCode(attested(pinOf(caseId, id).input)), OVERLAP, id)
  })

  it('a control trigger ending in the same ms as (or after) the probe create never confirms', () => {
    const input = attested(twin.input)
    const t = input.trigger
    assert.ok(t?.controlTrigger)
    const endingAt = (endedAtMs: number): string => {
      const controlTrigger = { ...t.controlTrigger!, endedAtMs }
      return oobBoundaryPinCode({ ...input, trigger: { ...t, controlTrigger } })
    }
    const create = input.probe.startedAtMs
    assert.equal(endingAt(create - 1), 'confirmed')
    for (const ms of [create, create + 1])
      assert.equal(endingAt(ms), 'causal_boundary_uncontrolled:control_twin_unordered')
  })
})

describe('C94-W1-K2 oob_custody: stored-trigger windows are kernel-verified (@kernel)', () => {
  const recorded = pinOf(
    'r305-c94-oob-trigger-control-untriggered-fp',
    'c94-untriggered-control-triggered-twin',
  )
  const twin = { input: attested(recorded.input) as OobCustodyInput }

  it('the 2nd-order twin confirms once its trigger hop is attested', () => {
    assert.equal(oobBoundaryPinCausalDelta(twin.input), null)
    assert.equal(oobBoundaryPinCode(structuredClone(twin.input)), 'confirmed')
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
    assert.equal(settle(pt, pt.startedAtMs + 1), 'confirmed')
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
    // The per-probe internal sentinel is the probe's alone only once the control stayed silent for the callback's
    // full grace; watched merely through the callback latency it keeps the overlap veto.
    assert.equal(verdictAt(hitAt + grace), 'confirmed')
    assert.equal(verdictAt(hitAt + grace - 1), 'oob_internal_control_overlap')
    assert.equal(verdictAt(hitAt + latency), 'oob_internal_control_overlap')
    // A same-pass / queue-drain fetch of the control right after the probe must stay observable.
    assert.equal(verdictAt(hitAt + latency - 1), 'oob_control_window_too_short')
    // A control whose trigger finishes at / after the probe create started is not control-first.
    const lateEnd = input.probe.startedAtMs
    assert.equal(verdictAt(hitAt + grace, lateEnd), 'control_twin_unordered')
    assert.equal(verdictAt(hitAt + grace, lateEnd - 2), 'control_twin_unordered')
    assert.equal(verdictAt(hitAt + grace, lateEnd - 3), 'confirmed')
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

describe('stored control-first sealed-plane isolation and noisy-TP parity (@kernel)', () => {
  const RUN_ID = 'run_r305_stored_ctrl_planes_01'
  const PROBE_TOKEN = 'kovo-oob1.1796199999500.6ePn4QlnOfBjslmHO69Nm_eF7EaBm-mSpuGANDWTfPo'
  const CTRL_TOKEN = 'kovo-oob1.1796200001500.Oczr72vF6Tek6VVtrPCPY3CVbIGAVRu2FIw9NWY2LL4'
  const SENTINEL = 'kovo-canary-internal-c54-k3-01'
  const SECRET = 'a1b2c3d4e5f60718293a4b5c6d7e8f90'
  const SERVED_SHA256 = sha256Hex(SECRET)
  const ORIGIN = 'https://app-a.example.test'

  const baseRequest = (
    overrideLedger?: (rows: RawFactExchangeInput[]) => RawFactExchangeInput[],
  ): OobCustodyCausalRequest => {
    const baseRows: RawFactExchangeInput[] = [
      {
        exchangeId: 'ex_ctrl_write',
        seq: 1,
        sentOrder: 1,
        doneOrder: 2,
        startedAtMs: 1796200002000,
        endedAtMs: 1796200002400,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/v1/webhooks',
        actorPersona: 'member-a',
        role: 'member',
        status: 201,
        requestHeaders: { 'content-type': 'application/json', cookie: 'sid=member-a' },
        requestBody: JSON.stringify({ url: `https://${CTRL_TOKEN}.invalid/` }),
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"ok":true}',
      },
      {
        exchangeId: 'ex_ctrl_trigger',
        seq: 2,
        sentOrder: 3,
        doneOrder: 4,
        startedAtMs: 1796200002500,
        endedAtMs: 1796200002600,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/v1/webhooks/fire',
        actorPersona: 'member-b',
        role: 'member',
        status: 200,
        requestHeaders: { 'content-type': 'application/json', cookie: 'sid=member-b' },
        requestBody: '',
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"ok":true}',
      },
      {
        exchangeId: 'ex_probe_write',
        seq: 3,
        sentOrder: 7,
        doneOrder: 8,
        startedAtMs: 1796200003000,
        endedAtMs: 1796200003400,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/v1/webhooks',
        actorPersona: 'member-a',
        role: 'member',
        status: 201,
        requestHeaders: { 'content-type': 'application/json', cookie: 'sid=member-a' },
        requestBody: JSON.stringify({ url: `https://${PROBE_TOKEN}.oob.test/` }),
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"ok":true}',
      },
      {
        exchangeId: 'ex_probe_trigger',
        seq: 4,
        sentOrder: 9,
        doneOrder: 10,
        startedAtMs: 1796200040000,
        endedAtMs: 1796200040100,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/v1/webhooks/fire',
        actorPersona: 'member-b',
        role: 'member',
        status: 200,
        requestHeaders: { 'content-type': 'application/json', cookie: 'sid=member-b' },
        requestBody: '',
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"ok":true}',
      },
    ]
    const ledger = overrideLedger ? overrideLedger(baseRows) : baseRows
    const byId = new Map(ledger.map(r => [r.exchangeId, r]))
    const span = (id: string) => {
      const r = byId.get(id)!
      return { exchangeId: id, startedAtMs: r.startedAtMs!, endedAtMs: r.endedAtMs! }
    }
    return {
      family: 'oob_custody',
      ledger,
      premises: [],
      probe: 'ex_probe_write',
      window: { kind: 'stored_trigger', trigger: 'ex_probe_trigger' },
      controlTwin: { kind: 'stored_trigger', write: 'ex_ctrl_write', trigger: 'ex_ctrl_trigger' },
      callback: {
        canary: { kind: 'host_minted', value: PROBE_TOKEN, entropyBits: 256 },
        arms: {
          kind: 'stored_trigger',
          write: span('ex_probe_write'),
          trigger: span('ex_probe_trigger'),
        },
        control: {
          kind: 'observed',
          canary: { kind: 'host_minted', value: CTRL_TOKEN, entropyBits: 256 },
          arms: {
            kind: 'stored_trigger',
            write: span('ex_ctrl_write'),
            trigger: span('ex_ctrl_trigger'),
          },
        },
        addressClass: 'disjoint_public_external_private_internal',
        externalBase: 'not_attested_private',
        listener: {
          hits: [
            {
              token: PROBE_TOKEN,
              protocol: 'https',
              peer: 'external',
              receivedAtMs: 1796200040050,
            },
          ],
          watchUntilMs: 1796200055050,
        },
        boundary: {
          kind: 'broker_custody',
          runId: RUN_ID,
          spentTokens: [],
          readback: { kind: 'none' },
          sentinelReceipts: [
            {
              token: SENTINEL,
              tokenRunId: RUN_ID,
              receiptKind: 'internal_hit',
              protocol: 'http',
              receivedAtMs: 1796200040060,
              servedSecretSha256: SERVED_SHA256,
            },
          ],
          directInternal: { kind: 'none' },
        },
      },
    }
  }

  const reasonOf = (req: OobCustodyCausalRequest): string => {
    const r = settleCausalProofRequest(req)
    if (r.ok) return 'confirmed'
    const u = r.unsat as { readonly reason?: string; readonly code?: string }
    return u.code ?? u.reason ?? r.rejectCode
  }

  it('rejects control write / trigger responseHeaders holding the sentinel, live token, or served secret', () => {
    assert.equal(reasonOf(baseRequest()), 'confirmed')
    const ctrlWriteHeader = baseRequest(rows =>
      rows.map(r =>
        r.exchangeId === 'ex_ctrl_write'
          ? {
              ...r,
              responseHeaders: {
                'content-type': 'application/json',
                location: `https://internal.example.test/s/${SENTINEL}`,
              },
            }
          : r,
      ),
    )
    assert.equal(reasonOf(ctrlWriteHeader), 'oob_internal_control_overlap')

    const ctrlTriggerHeader = baseRequest(rows =>
      rows.map(r =>
        r.exchangeId === 'ex_ctrl_trigger'
          ? {
              ...r,
              responseHeaders: {
                'content-type': 'application/json',
                'x-callback-ref': PROBE_TOKEN,
              },
            }
          : r,
      ),
    )
    assert.equal(reasonOf(ctrlTriggerHeader), 'oob_internal_control_overlap')

    const ctrlWriteSecretHeader = baseRequest(rows =>
      rows.map(r =>
        r.exchangeId === 'ex_ctrl_write'
          ? {
              ...r,
              responseHeaders: {
                'content-type': 'application/json',
                'x-served': SECRET,
              },
            }
          : r,
      ),
    )
    assert.equal(reasonOf(ctrlWriteSecretHeader), 'oob_readback_echo_not_isolated')
  })

  it('fails closed when any sibling exchange has an unrecorded request header plane', () => {
    const unrecordedSibling = baseRequest(rows => [
      rows[0]!,
      rows[1]!,
      {
        exchangeId: 'ex_sibling_unrecorded_headers',
        seq: 3,
        sentOrder: 5,
        doneOrder: 6,
        startedAtMs: 1796200002700,
        endedAtMs: 1796200002800,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/v1/admin/url-test',
        actorPersona: 'admin-a',
        role: 'admin',
        status: 200,
        requestHeaders: null,
        requestBody: '',
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: '{"ok":true}',
      },
      { ...rows[2]!, seq: 4 },
      { ...rows[3]!, seq: 5 },
    ])
    assert.equal(reasonOf(unrecordedSibling), 'oob_boundary_planes_unsealed')
  })

  it('checks responses of same-ms pre-write and concurrent exchanges by sealed hostOrder', () => {
    const sameMsPreWrite = baseRequest(rows => [
      rows[0]!,
      rows[1]!,
      {
        exchangeId: 'ex_pre_write_same_ms',
        seq: 3,
        sentOrder: 5,
        doneOrder: 6,
        startedAtMs: 1796200003000,
        endedAtMs: 1796200003000,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/v1/webhooks',
        actorPersona: 'member-a',
        role: 'member',
        status: 200,
        requestHeaders: { 'content-type': 'application/json', cookie: 'sid=member-a' },
        requestBody: '',
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ existingTarget: SENTINEL }),
      },
      { ...rows[2]!, seq: 4, startedAtMs: 1796200003000, endedAtMs: 1796200003000 },
      { ...rows[3]!, seq: 5 },
    ])
    assert.equal(reasonOf(sameMsPreWrite), 'oob_internal_control_overlap')

    const sameMsConcurrent = baseRequest(rows => [
      rows[0]!,
      rows[1]!,
      {
        exchangeId: 'ex_concurrent_same_ms',
        seq: 3,
        sentOrder: 5,
        doneOrder: 8,
        startedAtMs: 1796200003000,
        endedAtMs: 1796200003500,
        origin: ORIGIN,
        method: 'GET',
        pathAndQuery: '/api/v1/status',
        actorPersona: 'member-a',
        role: 'member',
        status: 200,
        requestHeaders: { 'content-type': 'application/json', cookie: 'sid=member-a' },
        requestBody: '',
        responseHeaders: { 'content-type': 'application/json' },
        responseBody: JSON.stringify({ sentinel: SENTINEL }),
      },
      { ...rows[2]!, seq: 4, sentOrder: 6, doneOrder: 7 },
      { ...rows[3]!, seq: 5 },
    ])
    assert.equal(reasonOf(sameMsConcurrent), 'oob_internal_control_overlap')
  })

  it('confirms a noisy stored-trigger TP with 204/302 headers, charset=utf-8, RFC 3339, bare %, Mongo _id, and prior 400 retry', () => {
    const noisyTp = baseRequest((rows): RawFactExchangeInput[] => [
      {
        exchangeId: 'ex_prior_400_retry',
        seq: 1,
        sentOrder: 1,
        doneOrder: 2,
        startedAtMs: 1796200001000,
        endedAtMs: 1796200001100,
        origin: ORIGIN,
        method: 'POST',
        pathAndQuery: '/api/v1/webhooks',
        actorPersona: 'member-a',
        role: 'member',
        status: 400,
        requestHeaders: {
          'content-type': 'application/json; charset=utf-8',
          cookie: 'sid=member-a',
        },
        requestBody: JSON.stringify({
          _id: '507f1f77bcf86cd799439010',
          id: 1,
          note: '50% invalid',
        }),
        responseHeaders: { 'content-type': 'application/json; charset=utf-8' },
        responseBody: JSON.stringify({
          error: 'validation_failed',
          at: '2026-06-15T12:34:50.000Z',
        }),
      },
      {
        ...rows[0]!,
        seq: 2,
        sentOrder: 3,
        doneOrder: 4,
        status: 201,
        requestHeaders: {
          'content-type': 'application/json; charset=utf-8',
          cookie: 'sid=member-a',
        },
        requestBody: JSON.stringify({
          _id: '507f1f77bcf86cd799439011',
          id: 7,
          createdAt: '2026-06-15T12:34:55.000Z',
          note: '15% discount',
          url: `https://${CTRL_TOKEN}.invalid/`,
        }),
        responseHeaders: {
          'content-type': 'application/json; charset=utf-8',
          location: '/api/v1/webhooks/7',
          'x-note': '100% ok',
        },
        responseBody: JSON.stringify({
          id: 7,
          _id: '507f1f77bcf86cd799439011',
          at: '2026-06-15T12:34:55.200Z',
        }),
      },
      {
        ...rows[1]!,
        seq: 3,
        sentOrder: 5,
        doneOrder: 6,
        status: 204,
        responseHeaders: { 'x-run-at': '2026-06-15T12:34:55.500Z' },
        responseBody: '',
      },
      {
        ...rows[2]!,
        seq: 4,
        sentOrder: 7,
        doneOrder: 8,
        status: 201,
        requestHeaders: {
          'content-type': 'application/json; charset=utf-8',
          cookie: 'sid=member-a',
        },
        requestBody: JSON.stringify({
          _id: '507f1f77bcf86cd799439012',
          id: 8,
          createdAt: '2026-06-15T12:34:56.789Z',
          note: '25% off',
          url: `https://${PROBE_TOKEN}.oob.test/`,
        }),
        responseHeaders: {
          'content-type': 'application/json; charset=utf-8',
          location: '/api/v1/webhooks/8',
        },
        responseBody: JSON.stringify({ id: 8, _id: '507f1f77bcf86cd799439012' }),
      },
      {
        ...rows[3]!,
        seq: 5,
        sentOrder: 9,
        doneOrder: 10,
        status: 200,
        responseHeaders: { 'content-type': 'application/json; charset=utf-8', 'x-rate': '100%' },
        responseBody: JSON.stringify({
          id: 8,
          _id: '507f1f77bcf86cd799439012',
          deliveredUrl: `https://${PROBE_TOKEN}.oob.test/`,
          at: '2026-06-15T12:35:33.100Z',
        }),
      },
    ])
    const v = settleCausalProofRequest(noisyTp)
    assert.ok(v.ok, reasonOf(noisyTp))
    assert.equal(
      v.evidence.effect === 'oob_callback' ? v.evidence.oobBoundaryTier : null,
      'internal_service_boundary',
    )
  })

  for (const id of [
    'r305-oob-stored-control-first-planes-fp',
    'r305-oob-stored-control-first-planes-fp-tp',
  ] as const) {
    const corpus = readJson(`tests/parity/corpus/${id}.json`) as CorpusCase
    for (const p of corpus.oobBoundaryPins) {
      it(`${id}/${p.id} settles on the causal oob_custody kernel`, () => {
        assertOobBoundaryPinCausal(p)
      })
    }
  }
})
