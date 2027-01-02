/**
 * @kernel
 * QA-F25EF5CEB n5: `adaptOobCustody` judges the benign control twin only off sealed wire exchanges. Every control span
 * names a sealed served exchange (never a phantom or probe id), carries exactly that exchange's sealed host stamps
 * (never caller-declared ms), its carrier transmitted the control canary on the wire, and it repeats the probe's
 * origin, operation and principal. The probe's own leaf spans are bound the same way. Each FP is a clean twin of the
 * sealed TP on the same fixture that would otherwise discharge the leaf on caller-declared host-ms arithmetic.
 *
 * QA-05f8bdf44 (2nd hit of the class): `adaptBlindExec` routes its leaf's probe and literal-control spans through the
 * same sealed-span binding, so the leaf's pre-probe veto, control-first order and latency windows never run on
 * caller-declared host ms either.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import {
  adaptBlindExec,
  adaptOobCustody,
  type BlindExecEvidence,
  type CausalAdapterEvaluation,
  type OobCustodyEvidence,
} from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import type {
  BlindExecEffectInput,
  HostExchangeSpan,
  OobCallbackEffectInput,
  OobListenerHit,
} from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { evaluateCausalProof } from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'
import { imdsTierCustody } from './helpers/oob-imds-tier-custody.ts'

const ORIGIN = 'https://app.example.test'
const OTHER_ORIGIN = 'https://admin.example.test'
const LISTENER = 'https://listener.example.test'
const PROBE_TOKEN = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL_TOKEN = 'controlCanaryBeta5R1nY6pJ2hD7sK0'

type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
/** One ledger row: its tag (exchange id), its wire record and its sealed host stamps (`null`: unstamped). */
type Row = readonly [string, Raw, readonly [number, number] | null]

const plane = (who: string): Record<string, string> => ({
  accept: 'application/json',
  'content-type': 'application/json',
  cookie: `sid=${who}`,
})
const store = (who: string, tokens: readonly string[], origin = ORIGIN): Raw => ({
  origin,
  method: 'POST',
  pathAndQuery: '/api/webhooks',
  // Host-attested member custody: the carrier-writer gate admits only an attested unprivileged writer.
  role: 'member',
  requestHeaders: plane(who),
  requestBody: JSON.stringify({ urls: tokens.map(t => `${LISTENER}/cb/${t}`) }),
  status: 201,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ id: 'w-1' }),
})
const trigger = (who: string): Raw => ({
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/notes/n-1/sync',
  role: 'member',
  requestHeaders: plane(who),
  requestBody: '{}',
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ ok: true }),
})

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arm: (tag: string) => CustodyArm
}
function seal(rows: readonly Row[]): Sealed {
  const exchanges = rows.map(([tag, raw, stamps], i) => ({
    ...raw,
    exchangeId: tag,
    seq: i + 1,
    // One stamp pair as both the causal host order and the host-ms window (P2-2B-Pre-5k3 seals them apart).
    ...(stamps === null
      ? {}
      : {
          sentOrder: stamps[0],
          doneOrder: stamps[1],
          startedAtMs: stamps[0],
          endedAtMs: stamps[1],
        }),
  }))
  const facts = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = new Map(facts.map(f => [f.exchangeId, p.arm(f)] as const))
  return {
    p,
    arm: tag => {
      const a = arms.get(tag)
      assert.ok(a, `no sealed arm ${tag}`)
      return a
    },
  }
}

const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const span = (exchangeId: string, startedAtMs: number, endedAtMs: number): HostExchangeSpan => ({
  exchangeId,
  startedAtMs,
  endedAtMs,
})
const hit = (token: string, receivedAtMs: number): OobListenerHit => ({
  token,
  protocol: 'https',
  peer: 'external',
  receivedAtMs,
})
function reasonOf(r: CausalAdapterEvaluation): string {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  if (r.ok) return ''
  // An adapter miss names its `reason`; an obligation-IR UNSAT names the failing leaf's `code`.
  const u = r.unsat as { reason?: string; code?: string }
  return `${r.rejectCode}:${u.reason ?? u.code ?? JSON.stringify(u)}`
}

// ---- direct trigger: the probe itself fires the canary; the control twin is the same request with its own token ----

interface DirectOpts {
  /** The control carrier's sealed stamps (the honest twin ran at [100, 110]). */
  readonly ctrlStamps?: readonly [number, number] | null
  /** The probe's sealed stamps (the honest probe ran at [200, 210]). */
  readonly probeStamps?: readonly [number, number] | null
  /** The leaf's declared control / probe spans (honest: the sealed stamps). */
  readonly ctrlSpan?: readonly [number, number]
  readonly probeSpan?: readonly [number, number]
  /** The tokens the control carrier sent on the wire (honest: the control canary alone). */
  readonly ctrlSent?: readonly string[]
  readonly ctrlWho?: string
  readonly ctrlOrigin?: string
  readonly hits?: readonly OobListenerHit[]
  readonly watchUntilMs?: number
}
function direct(o: DirectOpts = {}) {
  const ctrlStamps = o.ctrlStamps === undefined ? ([100, 110] as const) : o.ctrlStamps
  const probeStamps = o.probeStamps === undefined ? ([200, 210] as const) : o.probeStamps
  const s = seal([
    [
      'ctrl',
      store(o.ctrlWho ?? 'attacker', o.ctrlSent ?? [CONTROL_TOKEN], o.ctrlOrigin),
      ctrlStamps,
    ],
    ['probe', store('attacker', [PROBE_TOKEN]), probeStamps],
  ])
  const [cs, ce] = o.ctrlSpan ?? ctrlStamps ?? [100, 110]
  const [ps, pe] = o.probeSpan ?? probeStamps ?? [200, 210]
  const callback: OobCallbackEffectInput = {
    canary: minted(PROBE_TOKEN),
    arms: { kind: 'direct_trigger', trigger: span('probe', ps, pe) },
    control: {
      kind: 'observed',
      canary: minted(CONTROL_TOKEN),
      arms: { kind: 'direct_trigger', trigger: span('ctrl', cs, ce) },
    },
    addressClass: 'unattested',
    externalBase: 'attested_private',
    listener: { hits: o.hits ?? [hit(PROBE_TOKEN, 230)], watchUntilMs: o.watchUntilMs ?? 400 },
    boundary: {
      kind: 'broker_custody',
      runId: 'run-oob-tier',
      spentTokens: [],
      readback: { kind: 'none' },
      // A run-shared IMDS sentinel hit after the control's listener watch closed (kernel-derived Tier B).
      sentinelReceipts: [
        {
          token: 'imdsSentinelEpsilon9Kd3Fj7Gh1Ls5Zx',
          tokenRunId: 'run-oob-tier',
          receiptKind: 'imds_hit',
          protocol: 'http',
          receivedAtMs: 9000,
          servedSecretSha256: 'c0ffee'.padEnd(64, '0'),
        },
      ],
      directInternal: { kind: 'none' },
    },
  }
  const e: OobCustodyEvidence = {
    family: 'oob_custody',
    probe: s.arm('probe'),
    window: { kind: 'direct_trigger' },
    callback,
    controlTwin: { kind: 'direct_trigger', trigger: s.arm('ctrl') },
    premises: [],
  }
  return { s, e }
}

// ---- stored trigger: the actor stores the canary; another principal's served trigger later fires it ----

interface StoredOpts {
  /** The probe trigger's leaf span (honest: its sealed stamps [300, 310]). */
  readonly triggerSpan?: readonly [number, number]
  /** The control trigger's leaf span (honest: its sealed stamps [120, 130]). */
  readonly ctrlTriggerSpan?: readonly [number, number]
  readonly hits?: readonly OobListenerHit[]
}
function stored(o: StoredOpts = {}) {
  const s = seal([
    ['ctrl-w', store('attacker', [CONTROL_TOKEN]), [100, 110]],
    ['ctrl-t', trigger('owner'), [120, 130]],
    ['probe', store('attacker', [PROBE_TOKEN]), [200, 210]],
    ['probe-t', trigger('owner'), [300, 310]],
  ])
  const [ts, te] = o.triggerSpan ?? [300, 310]
  const [cts, cte] = o.ctrlTriggerSpan ?? [120, 130]
  const callback: OobCallbackEffectInput = {
    canary: minted(PROBE_TOKEN),
    arms: {
      kind: 'stored_trigger',
      write: span('probe', 200, 210),
      trigger: span('probe-t', ts, te),
    },
    control: {
      kind: 'observed',
      canary: minted(CONTROL_TOKEN),
      arms: {
        kind: 'stored_trigger',
        write: span('ctrl-w', 100, 110),
        trigger: span('ctrl-t', cts, cte),
      },
    },
    addressClass: 'disjoint_public_external_private_internal',
    externalBase: 'attested_private',
    listener: { hits: o.hits ?? [hit(PROBE_TOKEN, 350)], watchUntilMs: 600 },
    // P2-2B-Pre-5k4: a stored trigger confirms only on a kernel-derived tier (blind custody fails closed).
    boundary: imdsTierCustody(),
  }
  const e: OobCustodyEvidence = {
    family: 'oob_custody',
    probe: s.arm('probe'),
    window: { kind: 'stored_trigger', trigger: s.arm('probe-t') },
    callback,
    controlTwin: { kind: 'stored_trigger', write: s.arm('ctrl-w'), trigger: s.arm('ctrl-t') },
    premises: [],
  }
  return { s, e }
}

describe('adaptOobCustody: TP preservation over a wholly sealed control twin', () => {
  test('direct trigger: sealed spans, wire-sent control canary, same origin/operation/principal confirm', () => {
    const { s, e } = direct()
    const r = adaptOobCustody(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    const spec = {
      boundary: 'effect_controlled',
      probe: e.probe,
      effect: { kind: 'oob_callback', input: e.callback },
      premises: [],
    } as const
    assert.deepEqual(r, evaluateCausalProof(spec, s.p))
  })

  test("stored trigger: another principal's sealed trigger fires the stored canary", () => {
    const { s, e } = stored()
    const r = adaptOobCustody(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    assert.deepEqual(r.evidence, {
      effect: 'oob_callback',
      entropyBits: 128,
      premises: [],
      oobBoundaryTier: 'internal_imds_boundary',
    })
  })
})

describe('adaptOobCustody: clean-twin FP rejections (the control twin is sealed, never caller-declared)', () => {
  test('a control span whose host ms drift from its sealed exchange fails closed', () => {
    const { s, e } = direct({ ctrlStamps: [150, 160], ctrlSpan: [100, 110] })
    assert.equal(reasonOf(adaptOobCustody(e, s.p)), 'causal_spec_malformed:control_span_unsealed')
  })

  test('a control span widened past its sealed done stamp fails closed', () => {
    const { s, e } = direct({ ctrlSpan: [100, 190] })
    assert.equal(reasonOf(adaptOobCustody(e, s.p)), 'causal_spec_malformed:control_span_unsealed')
  })

  test('a stored control trigger span that is not its sealed exchange stamps fails closed', () => {
    // The sealed control trigger ran at [120, 130]; a declared [112, 118] is internally ordered (after the control
    // store, before the probe store), so only the seal binding rejects it.
    const { s, e } = stored({ ctrlTriggerSpan: [112, 118] })
    assert.equal(reasonOf(adaptOobCustody(e, s.p)), 'causal_spec_malformed:control_span_unsealed')
  })

  test('an unstamped control carrier binds no span (fail closed on unsealed host ms)', () => {
    const { s, e } = direct({ ctrlStamps: null, probeStamps: null })
    assert.equal(reasonOf(adaptOobCustody(e, s.p)), 'causal_spec_malformed:probe_span_unsealed')
  })

  test('a probe trigger span moved before a create-time prefetch hit fails closed', () => {
    // A prefetch hit at 250 lands between the sealed store [200, 210] and trigger [300, 310]; a declared trigger start
    // of 240 would hide it as post-trigger and discharge the leaf.
    const { s, e } = stored({ triggerSpan: [240, 250], hits: [hit(PROBE_TOKEN, 250)] })
    assert.equal(reasonOf(adaptOobCustody(e, s.p)), 'causal_spec_malformed:probe_span_unsealed')
    const honest = stored({ hits: [hit(PROBE_TOKEN, 250), hit(PROBE_TOKEN, 350)] })
    assert.equal(
      reasonOf(adaptOobCustody(honest.e, honest.s.p)),
      'causal_effect_unwitnessed:oob_pre_trigger_hit',
    )
  })

  test('a control carrier that never sent the control canary on the wire fails closed', () => {
    const { s, e } = direct({ ctrlSent: [] })
    assert.equal(
      reasonOf(adaptOobCustody(e, s.p)),
      'causal_boundary_uncontrolled:control_token_unbound',
    )
  })

  test("a control twin sent under another principal is not the probe's twin", () => {
    const { s, e } = direct({ ctrlWho: 'bystander' })
    assert.equal(
      reasonOf(adaptOobCustody(e, s.p)),
      'causal_boundary_uncontrolled:control_twin_shape_unbound',
    )
  })

  test("a control twin sent on another origin is not the probe's twin", () => {
    const { s, e } = direct({ ctrlOrigin: OTHER_ORIGIN })
    assert.equal(
      reasonOf(adaptOobCustody(e, s.p)),
      'causal_boundary_uncontrolled:control_twin_shape_unbound',
    )
  })

  test('a control span naming the probe exchange (self-echo) or a phantom id fails closed', () => {
    const { s, e } = direct()
    const ctl = e.callback.control
    assert.ok(ctl.kind === 'observed')
    for (const declared of ['probe', 'ctrl-phantom']) {
      const control: OobCallbackEffectInput['control'] = {
        ...ctl,
        arms: { kind: 'direct_trigger', trigger: span(declared, 100, 110) },
      }
      const forged: OobCustodyEvidence = { ...e, callback: { ...e.callback, control } }
      assert.equal(
        reasonOf(adaptOobCustody(forged, s.p)),
        'causal_spec_malformed:control_span_unbound',
      )
    }
  })
})

// ---- R3-05 review (n5): the corpus pin routes the strongest near-miss through the sealed-span gate ----

const ROUTES = {
  oob_stored_sealed_spans: () => stored(),
  oob_probe_trigger_span_before_prefetch: () =>
    stored({ triggerSpan: [240, 250], hits: [hit(PROBE_TOKEN, 250)] }),
  oob_honest_spans_prefetch: () => stored({ hits: [hit(PROBE_TOKEN, 250)] }),
  oob_control_trigger_span_drift: () => stored({ ctrlTriggerSpan: [112, 118] }),
} as const satisfies Record<string, () => { s: Sealed; e: OobCustodyEvidence }>
const REVIEW_CASE = 'r305-n5-review-oob-probe-span-prefetch-fp'
const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))
const reviewCorpus = readRepoJson(`tests/parity/corpus/${REVIEW_CASE}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly sealedControlPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly route: keyof typeof ROUTES
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }[]
}

describe('R3-05 review (n5): leaf host-ms spans are their sealed stamps (corpus pins)', () => {
  test('the review case is a rejecting FP pin routing every review route', () => {
    assert.equal(reviewCorpus.id, REVIEW_CASE)
    assert.equal(reviewCorpus.side, 'fp')
    assert.equal(reviewCorpus.expected.confirmed, false)
    assert.ok(
      reviewCorpus.covers.files.includes(
        'src/server/kernel/causal/adapters/non-authz-causal-adapter.ts',
      ),
    )
    const routes = reviewCorpus.sealedControlPins.map(p => p.route)
    assert.deepEqual(new Set(routes), new Set(Object.keys(ROUTES)))
    assert.equal(
      (readRepoJson(`tests/parity/pin-signatures/${REVIEW_CASE}.json`) as { id: string }).id,
      REVIEW_CASE,
    )
  })
  for (const pin of reviewCorpus.sealedControlPins) {
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const { s, e } = ROUTES[pin.route]()
      const r = adaptOobCustody(e, s.p)
      if (pin.expected.confirmed) assert.equal(r.ok, true, JSON.stringify(r))
      else assert.equal(reasonOf(r), pin.expected.reason)
    })
  }
})

// ---- QA-05f8bdf44: blind_exec leaf spans ride the same sealed-span binding ----

const EVALUATED = 'e3b0c44298fc1c149afbf4c8996fb924'
const FRAG_A = 'opA5f1d2c9'
const FRAG_B = 'opB77a9e04'
const LITERAL = 'literalControlCanary9Zq4Wm2Xc8Vb'
const render = (template: string): Raw => ({
  origin: ORIGIN,
  method: 'POST',
  pathAndQuery: '/api/render',
  requestHeaders: plane('attacker'),
  requestBody: JSON.stringify({ template }),
  status: 200,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify({ ok: true }),
})
/** The arm's sealed request planes, as an honest host records them (target, header values, raw body). */
const sealedPlanes = (arm: CustodyArm): readonly string[] => [
  arm.fact.pathAndQuery,
  ...Object.values(arm.fact.requestHeaders),
  ...(arm.fact.requestBody === null ? [] : [arm.fact.requestBody]),
]

interface BlindOpts {
  /** The sealed stamps (honest: the literal control ran at [100, 110], the probe at [200, 210]). */
  readonly ctrlStamps?: readonly [number, number] | null
  readonly probeStamps?: readonly [number, number] | null
  /** The leaf's declared spans (honest: the sealed stamps). */
  readonly ctrlSpan?: readonly [number, number]
  readonly probeSpan?: readonly [number, number]
  /** The leaf's declared span ids (honest: their own arms). */
  readonly ctrlSpanId?: string
  readonly probeSpanId?: string
  /** When the evaluated value reached the listener (honest: 230) and how long the channel was watched. */
  readonly observedAtMs?: number
  readonly observedUntilMs?: number
}
function blind(o: BlindOpts = {}) {
  const ctrlStamps = o.ctrlStamps === undefined ? ([100, 110] as const) : o.ctrlStamps
  const probeStamps = o.probeStamps === undefined ? ([200, 210] as const) : o.probeStamps
  const s = seal([
    ['ctrl', render(LITERAL), ctrlStamps],
    ['probe', render(`{{slot(${FRAG_A},${FRAG_B})}}`), probeStamps],
  ])
  const [ctl, prb] = [s.arm('ctrl'), s.arm('probe')]
  const [cs, ce] = o.ctrlSpan ?? ctrlStamps ?? [100, 110]
  const [ps, pe] = o.probeSpan ?? probeStamps ?? [200, 210]
  const exec: BlindExecEffectInput = {
    channel: { kind: 'fs_sentinel_drop', mount: { kind: 'writable' } },
    challenge: {
      kind: 'host_minted',
      fragments: [FRAG_A, FRAG_B],
      evaluated: EVALUATED,
      entropyBits: 128,
    },
    probe: {
      exchange: span(o.probeSpanId ?? 'probe', ps, pe),
      request: { kind: 'whole', planes: sealedPlanes(prb) },
    },
    control: {
      kind: 'observed',
      literal: minted(LITERAL),
      exchange: span(o.ctrlSpanId ?? 'ctrl', cs, ce),
      request: { kind: 'whole', planes: sealedPlanes(ctl) },
    },
    observations: [
      { kind: 'whole', value: `GET /${EVALUATED}`, peer: 'external', atMs: o.observedAtMs ?? 230 },
    ],
    observedUntilMs: o.observedUntilMs ?? 400,
    actorBoundary: { actor: 'low' },
  }
  const e: BlindExecEvidence = {
    family: 'blind_exec',
    probe: prb,
    literalControl: ctl,
    exec,
    premises: [],
  }
  return { s, e }
}
const judgeBlind = (o: BlindOpts = {}): CausalAdapterEvaluation => {
  const { s, e } = blind(o)
  return adaptBlindExec(e, s.p)
}

describe('adaptBlindExec: TP preservation over sealed probe / literal-control spans', () => {
  test('sealed spans: the evaluated value reaches the listener after the probe; equals the evaluator discharge', () => {
    const { s, e } = blind()
    const r = adaptBlindExec(e, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    const spec = {
      boundary: 'effect_controlled',
      probe: e.probe,
      effect: { kind: 'blind_exec', input: e.exec },
      premises: [],
    } as const
    assert.deepEqual(r, evaluateCausalProof(spec, s.p))
  })
})

describe('adaptBlindExec: clean-twin FP rejections (leaf spans are sealed stamps, never caller-declared ms)', () => {
  test('a probe span moved before a pre-probe observation fails closed', () => {
    // The value reached the listener at 195, before the sealed probe was sent at 200; a declared probe start of 190
    // would read it as post-probe and discharge the leaf.
    assert.equal(
      reasonOf(judgeBlind({ probeSpan: [190, 210], observedAtMs: 195 })),
      'causal_spec_malformed:probe_span_unsealed',
    )
    assert.equal(
      reasonOf(judgeBlind({ observedAtMs: 195 })),
      'causal_effect_unwitnessed:blind_exec_pre_probe_observation',
    )
  })

  test('a probe span moved later to shrink the latency the control watch must cover fails closed', () => {
    // Observed at 300 against the sealed probe start 200 needs a watch to 400; a declared start of 260 needs only 340.
    assert.equal(
      reasonOf(judgeBlind({ probeSpan: [260, 270], observedAtMs: 300, observedUntilMs: 350 })),
      'causal_spec_malformed:probe_span_unsealed',
    )
    assert.equal(
      reasonOf(judgeBlind({ observedAtMs: 300, observedUntilMs: 350 })),
      'causal_boundary_uncontrolled:blind_exec_control_window_too_short',
    )
  })

  test('a literal-control span whose host ms drift from its sealed exchange fails closed', () => {
    assert.equal(
      reasonOf(judgeBlind({ ctrlSpan: [100, 190] })),
      'causal_spec_malformed:control_span_unsealed',
    )
    assert.equal(
      reasonOf(judgeBlind({ ctrlStamps: [150, 160], ctrlSpan: [100, 110] })),
      'causal_spec_malformed:control_span_unsealed',
    )
  })

  test('unstamped arms bind no span (fail closed on unsealed host ms)', () => {
    assert.equal(
      reasonOf(judgeBlind({ probeStamps: null })),
      'causal_spec_malformed:probe_span_unsealed',
    )
    assert.equal(
      reasonOf(judgeBlind({ ctrlStamps: null })),
      'causal_spec_malformed:control_span_unsealed',
    )
  })

  test('a probe span naming the control exchange binds no probe span', () => {
    assert.equal(
      reasonOf(judgeBlind({ probeSpanId: 'ctrl', probeSpan: [100, 110] })),
      'causal_spec_malformed:probe_span_unsealed',
    )
  })
})

// ---- R3-05 review pin (QA-05f8bdf44): both timing-span adapters route through the one sealed-span binding ----

const SPAN_ROUTES = {
  blind_sealed_spans: () => judgeBlind(),
  blind_probe_span_before_pre_probe_observation: () =>
    judgeBlind({ probeSpan: [190, 210], observedAtMs: 195 }),
  blind_honest_spans_pre_probe_observation: () => judgeBlind({ observedAtMs: 195 }),
  blind_probe_span_shrinks_control_window: () =>
    judgeBlind({ probeSpan: [260, 270], observedAtMs: 300, observedUntilMs: 350 }),
  blind_control_span_drift: () => judgeBlind({ ctrlStamps: [150, 160], ctrlSpan: [100, 110] }),
  blind_unstamped_probe: () => judgeBlind({ probeStamps: null }),
  oob_direct_sealed_spans: () => {
    const { s, e } = direct()
    return adaptOobCustody(e, s.p)
  },
  oob_stored_sealed_spans: () => {
    const { s, e } = stored()
    return adaptOobCustody(e, s.p)
  },
  oob_control_span_drift: () => {
    const { s, e } = direct({ ctrlStamps: [150, 160], ctrlSpan: [100, 110] })
    return adaptOobCustody(e, s.p)
  },
} as const satisfies Record<string, () => CausalAdapterEvaluation>
const SPAN_CASE = 'r305-qa-05f8bdf44-blind-exec-unsealed-span-fp'
const spanCorpus = readRepoJson(`tests/parity/corpus/${SPAN_CASE}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly sealedSpanPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly route: keyof typeof SPAN_ROUTES
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }[]
}

describe('R3-05 review (QA-05f8bdf44): one sealed-span binding for every timing-span adapter (corpus pins)', () => {
  test('the case is a rejecting FP pin routing every route', () => {
    assert.equal(spanCorpus.id, SPAN_CASE)
    assert.equal(spanCorpus.side, 'fp')
    assert.equal(spanCorpus.expected.confirmed, false)
    assert.ok(
      spanCorpus.covers.files.includes(
        'src/server/kernel/causal/adapters/non-authz-causal-adapter.ts',
      ),
    )
    const routes = spanCorpus.sealedSpanPins.map(p => p.route)
    assert.deepEqual(new Set(routes), new Set(Object.keys(SPAN_ROUTES)))
    assert.equal(
      (readRepoJson(`tests/parity/pin-signatures/${SPAN_CASE}.json`) as { id: string }).id,
      SPAN_CASE,
    )
  })
  for (const pin of spanCorpus.sealedSpanPins) {
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const r = SPAN_ROUTES[pin.route]()
      if (pin.expected.confirmed) assert.equal(r.ok, true, JSON.stringify(r))
      else assert.equal(reasonOf(r), pin.expected.reason)
    })
  }
})

// ---- Independent R3-05 review pin (QA-05f8bdf44): an in-flight literal control never reads as control-first ----

const OVERLAP_ROUTES = {
  blind_sealed_spans: () => judgeBlind(),
  blind_overlap_control_narrowed_span: () =>
    judgeBlind({ ctrlStamps: [150, 250], ctrlSpan: [150, 160] }),
  blind_overlap_control_honest_span: () => judgeBlind({ ctrlStamps: [150, 250] }),
  blind_unstamped_control_declared_ms: () => judgeBlind({ ctrlStamps: null, ctrlSpan: [100, 110] }),
} as const satisfies Record<string, () => CausalAdapterEvaluation>
const OVERLAP_CASE = 'r305-qa-05f8bdf44-review-blind-exec-control-overlap-fp'
const overlapCorpus = readRepoJson(`tests/parity/corpus/${OVERLAP_CASE}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly reviewSpanPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly route: keyof typeof OVERLAP_ROUTES
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }[]
}

describe('R3-05 independent review (QA-05f8bdf44): overlapping literal control (corpus pins)', () => {
  test('the case is a rejecting FP pin routing every route', () => {
    assert.equal(overlapCorpus.id, OVERLAP_CASE)
    assert.equal(overlapCorpus.side, 'fp')
    assert.equal(overlapCorpus.expected.confirmed, false)
    const routes = overlapCorpus.reviewSpanPins.map(p => p.route)
    assert.deepEqual(new Set(routes), new Set(Object.keys(OVERLAP_ROUTES)))
  })
  for (const pin of overlapCorpus.reviewSpanPins) {
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const r = OVERLAP_ROUTES[pin.route]()
      if (pin.expected.confirmed) assert.equal(r.ok, true, JSON.stringify(r))
      else assert.equal(reasonOf(r), pin.expected.reason)
    })
  }
})
