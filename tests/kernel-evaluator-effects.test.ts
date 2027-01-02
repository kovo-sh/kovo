/**
 * @kernel
 * C95-E-WIRE: `evaluateCausalProof()` composes the E1 / E2 / E3 effect leaves. A bounded `read_disclosure` runs
 * under the claim / control / custody stages; the self-controlled leaves (`oob_callback`, `blind_exec`,
 * `event_plane`, `mixed_op_race`) run under a tagged `effect_controlled` spec whose leaf judges its own control. Pins:
 * each self-controlled TP confirms, its clean twin rejects with the leaf's own reason, a leaf that names another probe
 * is `effect_omits_probe`, a cast cross-variant spec is `effect_boundary_mismatch`, and a read-disclosure denial
 * recorded before the plant is a stale control.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { EventPlaneEffectInput } from '../src/server/kernel/causal/effects/event-plane-race-effect.ts'
import type {
  BlindExecEffectInput,
  OobCallbackEffectInput,
} from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import {
  evaluateCausalProof,
  type CausalProofEvaluation,
  type CausalProofSpec,
  type CausalRejectCode,
  type EffectControlledCausalProofSpec,
  type SelfControlledCausalEffect,
} from '../src/server/kernel/causal/evaluator.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  foldStatus,
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'

const ORIGIN = 'https://app.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
/** A row; `seq` (completion order) defaults to its position and must agree with its host order stamps. */
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'> & { readonly seq?: number }

const plane = (who: string | null): Record<string, string> => ({
  accept: 'application/json',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
})
const send = (
  who: string | null,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: unknown,
): Raw => ({
  method,
  pathAndQuery: path,
  requestHeaders: {
    ...plane(who),
    ...(req === undefined ? {} : { 'content-type': 'application/json' }),
  },
  ...(req === undefined ? {} : { requestBody: JSON.stringify(req) }),
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arms: readonly CustodyArm[]
  readonly ids: readonly string[]
}
function seal(raws: readonly Raw[]): Sealed {
  const exchanges = raws.map((r, i) => ({
    origin: ORIGIN,
    ...r,
    exchangeId: `ex-${i + 1}`,
    seq: r.seq ?? i + 1,
  }))
  const facts: readonly FactExchange[] = buildEvidenceFactGraph({ exchanges }).exchanges
  const p = projectFactEvidence(facts, sealLiveEvidenceView)
  assert.ok(p)
  const arms = facts.map(f => {
    const a = p.arm(f)
    assert.ok(a)
    return a
  })
  return { p, arms, ids: facts.map(f => f.exchangeId) }
}

function rejected(r: CausalProofEvaluation, code: CausalRejectCode, reason: string): void {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat
  assert.equal(
    'kind' in u && u.kind === 'primitive' ? u.reason : String((u as { code: string }).code),
    reason,
    JSON.stringify(u),
  )
  assert.ok(typeof u.nextMove === 'string' && u.nextMove.length > 0)
}
const spec = (
  probe: CustodyArm,
  effect: SelfControlledCausalEffect,
): EffectControlledCausalProofSpec => ({
  boundary: 'effect_controlled',
  probe,
  effect,
  premises: [],
})

const PROBE_TOKEN = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL_TOKEN = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const span = (exchangeId: string, startedAtMs: number, endedAtMs: number) => ({
  exchangeId,
  startedAtMs,
  endedAtMs,
})

/** One sealed probe exchange (the leaf input names `ex-1`) and its host-stamped inert control twin (`ex-2`). */
const oneProbe = () =>
  seal([
    {
      ...send('attacker', 'POST', '/api/fetch', 200, { ok: true }, { url: PROBE_TOKEN }),
      ...{ sentOrder: 200, doneOrder: 210 },
    },
    {
      ...send(
        'attacker',
        'POST',
        '/api/fetch',
        502,
        {},
        { url: `https://${CONTROL_TOKEN}.invalid/` },
      ),
      ...{ sentOrder: 100, doneOrder: 110 },
    },
  ])
/**
 * P2-2B-Pre-5k3: the OOB pair as a consistent sealed ledger: the inert control (`ex-2`) completed before the probe
 * (`ex-1`) was sent, so it also completes first (`seq`); the effect orders arms on sealed host order alone.
 */
const oobPair = () => {
  const s = seal([
    {
      ...send('attacker', 'POST', '/api/fetch', 200, { ok: true }, { url: PROBE_TOKEN }),
      ...{
        seq: 2,
        role: 'member',
        sentOrder: 200,
        doneOrder: 210,
        startedAtMs: 200,
        endedAtMs: 210,
      },
    },
    {
      ...send(
        'attacker',
        'POST',
        '/api/fetch',
        502,
        {},
        { url: `https://${CONTROL_TOKEN}.invalid/` },
      ),
      ...{
        seq: 1,
        role: 'member',
        sentOrder: 100,
        doneOrder: 110,
        startedAtMs: 100,
        endedAtMs: 110,
      },
    },
  ])
  return { ...s, probe: s.arms.find(a => a.fact.exchangeId === 'ex-1')! }
}
const oob = (hits: OobCallbackEffectInput['listener']['hits']): OobCallbackEffectInput => ({
  canary: minted(PROBE_TOKEN),
  arms: { kind: 'direct_trigger', trigger: span('ex-1', 200, 210) },
  control: {
    kind: 'observed',
    canary: minted(CONTROL_TOKEN),
    arms: { kind: 'direct_trigger', trigger: span('ex-2', 100, 110) },
  },
  addressClass: 'unattested',
  externalBase: 'attested_private',
  listener: { hits, watchUntilMs: 400 },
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
})
const EVALUATED = 'e3b0c44298fc1c149afbf4c8996fb924'
const LITERAL = 'literalControlCanary9Zq4Wm2Xc8Vb'
const FRAGMENT = 'opA5f1d2c9'
/** The arm's sealed request planes, as an honest host records them (target, header values, raw body). */
const sealedPlanes = (arm: CustodyArm): readonly string[] => [
  arm.fact.pathAndQuery,
  ...Object.values(arm.fact.requestHeaders),
  ...(arm.fact.requestBody === null ? [] : [arm.fact.requestBody]),
]
/**
 * One sealed render probe (`ex-1`) sending only the challenge fragment (a body or a query `cb` may add more), behind
 * its sealed literal control (`ex-2`), which completed first.
 */
const renderProbe = (path = '/api/render', req: unknown = { t: FRAGMENT }) => {
  const s = seal([
    {
      ...send('attacker', 'POST', path, 200, { ok: true }, req),
      ...{ seq: 2, sentOrder: 200, doneOrder: 210, startedAtMs: 200, endedAtMs: 210 },
    },
    {
      ...send('attacker', 'POST', path, 200, { ok: true }, { t: LITERAL }),
      ...{ seq: 1, sentOrder: 100, doneOrder: 110, startedAtMs: 100, endedAtMs: 110 },
    },
  ])
  return { ...s, arms: s.arms.filter(a => a.fact.exchangeId === 'ex-1') }
}
const blind = (
  observed: boolean,
  planes: readonly string[] = [`{"t":"${FRAGMENT}"}`],
): BlindExecEffectInput => ({
  channel: { kind: 'fs_sentinel_drop', mount: { kind: 'writable' } },
  challenge: {
    kind: 'host_minted',
    fragments: [FRAGMENT],
    evaluated: EVALUATED,
    entropyBits: 128,
  },
  probe: {
    exchange: span('ex-1', 200, 210),
    request: { kind: 'whole', planes },
  },
  control: {
    kind: 'observed',
    literal: minted(LITERAL),
    exchange: span('ex-2', 100, 110),
    request: { kind: 'whole', planes: [`{"t":"${LITERAL}"}`] },
  },
  observations: observed
    ? [{ kind: 'whole', value: `GET /${EVALUATED}`, peer: 'external', atMs: 205 }]
    : [],
  observedUntilMs: 400,
  actorBoundary: { actor: 'low' },
})

describe('evaluateCausalProof: effect_controlled oob_callback / blind_exec', () => {
  test('TP oob_callback: entropy from the host canary; clean twin without a connection hit rejects', () => {
    const s = oobPair()
    const r = evaluateCausalProof(spec(s.probe, { kind: 'oob_callback', input: oob([]) }), s.p)
    rejected(r, 'causal_effect_unwitnessed', 'oob_no_connection_hit')
    const hit = {
      token: PROBE_TOKEN,
      protocol: 'https',
      peer: 'external',
      receivedAtMs: 205,
    } as const
    const tp = evaluateCausalProof(spec(s.probe, { kind: 'oob_callback', input: oob([hit]) }), s.p)
    assert.ok(tp.ok, JSON.stringify(tp))
    assert.deepEqual(tp.evidence, {
      effect: 'oob_callback',
      entropyBits: 128,
      premises: [],
      oobBoundaryTier: 'internal_imds_boundary',
    })
    assert.ok(Object.isFrozen(tp.evidence) && Object.isFrozen(tp.verdict))
  })

  test('TP blind_exec over the sealed request planes; clean twin never observed rejects', () => {
    const s = renderProbe()
    const planes = sealedPlanes(s.arms[0]!)
    const tp = spec(s.arms[0]!, { kind: 'blind_exec', input: blind(true, planes) })
    assert.ok(evaluateCausalProof(tp, s.p).ok)
    rejected(
      evaluateCausalProof(
        spec(s.arms[0]!, { kind: 'blind_exec', input: blind(false, planes) }),
        s.p,
      ),
      'causal_effect_unwitnessed',
      'blind_exec_not_observed',
    )
  })

  test('FP: a leaf naming another exchange than the cited probe never binds', () => {
    const s = seal([
      send('attacker', 'POST', '/api/fetch', 200, { ok: true }, { url: 'x' }),
      send('attacker', 'POST', '/api/fetch', 200, { ok: true }, { url: PROBE_TOKEN }),
    ])
    rejected(
      evaluateCausalProof(spec(s.arms[1]!, { kind: 'blind_exec', input: blind(true) }), s.p),
      'causal_spec_malformed',
      'effect_omits_probe',
    )
    const forged = { ...s.arms[0]! }
    rejected(
      evaluateCausalProof(spec(forged, { kind: 'blind_exec', input: blind(true) }), s.p),
      'causal_spec_malformed',
      'arm_foreign',
    )
  })

  test('FP: a premise handed off to another probe never carries over', () => {
    const s = oobPair()
    const hit = {
      token: PROBE_TOKEN,
      protocol: 'https',
      peer: 'external',
      receivedAtMs: 205,
    } as const
    const base = spec(s.probe, { kind: 'oob_callback', input: oob([hit]) })
    const premise = {
      kind: 'same_epoch_union',
      bProbe: 'ex-9',
    } as unknown as EffectControlledCausalProofSpec['premises'][number]
    rejected(
      evaluateCausalProof({ ...base, premises: [premise] }, s.p),
      'causal_premise_unmet',
      'premise_probe_mismatch',
    )
  })
})

describe('evaluateCausalProof: effect_controlled event_plane / mixed_op_race probe binding', () => {
  const HEX = '0123456789abcdef'
  const canary = { value: '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24', alphabet: HEX, length: 32 }
  const event = (target: string): EventPlaneEffectInput => {
    const probe = {
      plane: 'ws_frame',
      streamId: 'ex-1',
      target,
      principal: { kind: 'persona', fingerprint: 'fp-actor' },
      open: { kind: 'subscribed', tick: 1 },
      units: [
        {
          kind: 'ws_frame',
          tick: 5,
          direction: 's2c',
          final: true,
          data: `{"b":"${canary.value}"}`,
        },
      ],
      termination: { kind: 'server_end', trailingFragment: false, tick: 7 },
    } as const
    return {
      plane: 'ws_frame',
      canary,
      victimWrite: {
        id: 'w-1',
        tick: 4,
        principal: { kind: 'persona', fingerprint: 'fp-victim' },
        outcome: foldStatus(201),
        requestText: `{"b":"${canary.value}"}`,
      },
      probe,
      audience: { kind: 'private', actor: 'outsider' },
      control: {
        ...probe,
        streamId: 'ctl',
        principal: { kind: 'anonymous' },
        open: { kind: 'refused', tick: 6, status: 401 },
        units: [],
        termination: { kind: 'server_end', trailingFragment: false, tick: 6 },
      },
      otherWrites: [],
    }
  }

  test('TP event_plane on the cited subscription; another target never binds', () => {
    const s = seal([send('attacker', 'GET', '/ws/rooms/r1', 200, {})])
    const tp = evaluateCausalProof(
      spec(s.arms[0]!, { kind: 'event_plane', input: event('/ws/rooms/r1') }),
      s.p,
    )
    assert.ok(tp.ok, JSON.stringify(tp))
    assert.deepEqual(tp.evidence, { effect: 'event_plane', entropyBits: 128, premises: [] })
    rejected(
      evaluateCausalProof(
        spec(s.arms[0]!, { kind: 'event_plane', input: event('/ws/rooms/r2') }),
        s.p,
      ),
      'causal_spec_malformed',
      'effect_omits_probe',
    )
  })

  test('FP mixed_op_race: a probe outside the burst never binds', () => {
    const s = oneProbe()
    const input = {
      invariant: {
        kind: 'conserved_quantity',
        path: [{ kind: 'key', key: 'balance' }],
        burst: {
          runId: 'b',
          freshStateId: 's1',
          baseline: { kind: 'unobserved' },
          slots: [],
          settled: { kind: 'unobserved' },
        },
        sequential: [],
      },
      stateCustody: { kind: 'forked_equal' },
      barrierOverlap: { kind: 'unattested' },
      otherWrites: [],
    } as const
    rejected(
      evaluateCausalProof(spec(s.arms[0]!, { kind: 'mixed_op_race', input }), s.p),
      'causal_spec_malformed',
      'effect_omits_probe',
    )
  })
})

const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
const PREVIEW = '/api/notes/n-1/preview'
describe('evaluateCausalProof: bounded read_disclosure and the spec-variant ADT', () => {
  /** Viewer baseline, [peer denial], owner plant, [peer denial], viewer exposure, anonymous read. */
  const secret = (denialBeforePlant: boolean) => {
    const peer = send('peer', 'GET', PREVIEW, 403, { error: 'denied' })
    const s = seal([
      send('attacker', 'GET', PREVIEW, 200, { id: 'n-1' }),
      ...(denialBeforePlant ? [peer] : []),
      send('owner', 'PATCH', '/api/notes/n-1', 200, { ok: true }, { memo: SECRET }),
      ...(denialBeforePlant ? [] : [peer]),
      send('attacker', 'GET', PREVIEW, 200, { id: 'n-1', memo: SECRET }),
      send(null, 'GET', PREVIEW, 401, { error: 'login' }),
    ])
    const [low, x, y, exposure, anon] = s.arms
    const [plant, ctrl] = denialBeforePlant ? [y!, x!] : [x!, y!]
    const bounded: CausalProofSpec<'cross_tenant'> = {
      claim: { dimension: 'cross_tenant', probe: exposure! },
      control: { kind: 'peer_denied', ctrl, tenancy: 'cross_tenant' },
      entitlement: {
        kind: 'victim_tenancy',
        victim: plant,
        tenancy: 'cross_tenant',
        canaryCustody: { kind: 'owner_canary_veto' },
      },
      effect: {
        kind: 'read_disclosure',
        disclosure: {
          kind: 'secret_mint',
          mint: { mintId: 's-1', alphabet: '0123456789abcdef', length: 32, value: SECRET },
          plant,
          viewerBaseline: { kind: 'observed', arm: low! },
          exposure: exposure!,
          fieldPath: [{ kind: 'key', key: 'memo' }],
          anonControl: anon!,
          otherWrites: [],
        },
      },
      premises: [],
    }
    return { s, bounded }
  }

  test('TP secret_mint across the tenant line', () => {
    const { s, bounded } = secret(false)
    const r = evaluateCausalProof(bounded, s.p)
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.evidence.effect, 'read_disclosure')
  })

  test('R3-05 FP: a peer denial recorded before the plant is a stale control', () => {
    const { s, bounded } = secret(true)
    rejected(
      evaluateCausalProof(bounded, s.p),
      'causal_boundary_uncontrolled',
      'control_state_stale',
    )
  })

  test('FP cast spec: a self-controlled effect under a boundary, or a bounded effect tagged effect_controlled', () => {
    const { s, bounded } = secret(false)
    const crossed = { ...bounded, effect: { kind: 'blind_exec', input: blind(true) } }
    rejected(
      evaluateCausalProof(crossed as unknown as CausalProofSpec<'cross_tenant'>, s.p),
      'causal_spec_malformed',
      'effect_boundary_mismatch',
    )
    const tagged = {
      boundary: 'effect_controlled',
      probe: bounded.claim.probe,
      effect: bounded.effect,
      premises: [],
    }
    rejected(
      evaluateCausalProof(tagged as unknown as EffectControlledCausalProofSpec, s.p),
      'causal_spec_malformed',
      'effect_boundary_mismatch',
    )
    // Zero-hub review: the registry holds read_disclosure too; a registry-shaped claim never skips its boundary.
    const { effect } = bounded
    assert.equal(effect.kind, 'read_disclosure')
    const registryShaped = { ...tagged, effect: { kind: effect.kind, input: effect.disclosure } }
    rejected(
      evaluateCausalProof(registryShaped as unknown as EffectControlledCausalProofSpec, s.p),
      'causal_spec_malformed',
      'effect_boundary_mismatch',
    )
    const unknown = { ...bounded, effect: { kind: 'aux_mail' } }
    rejected(
      evaluateCausalProof(unknown as unknown as CausalProofSpec<'cross_tenant'>, s.p),
      'causal_spec_malformed',
      'unknown_effect',
    )
  })
})

/**
 * R3-05 review pin `r305-c95-w2-review-wiring-blind-exec-unsealed-planes-fp` (C95-E-WIRE): the effect_controlled
 * blind_exec leaf's recorded request planes are exactly the cited probe's sealed planes, so the echo veto never runs
 * on caller bytes. Each corpus pin names where the probe carries the evaluated value and how the leaf records planes.
 */
describe('R3-05 review: blind_exec request planes bind to the sealed probe (corpus pins)', () => {
  type Carry = 'none' | 'query' | 'body'
  type Planes = 'sealed' | 'body_only' | 'fragment_body' | 'sealed_plus_extra'
  interface WiringPin {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly carry: Carry
    readonly planes: Planes
    readonly expected: {
      readonly confirmed: boolean
      readonly rejectCode?: CausalRejectCode
      readonly reason?: string
    }
  }
  const CASE = 'r305-c95-w2-review-wiring-blind-exec-unsealed-planes-fp'
  const read = (rel: string): unknown =>
    JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))
  const corpus = read(`tests/parity/corpus/${CASE}.json`) as {
    readonly id: string
    readonly side: string
    readonly expected: { readonly confirmed: boolean }
    readonly covers: { readonly files: readonly string[] }
    readonly causalWiringPins: readonly WiringPin[]
  }
  const fragmentBody = JSON.stringify({ t: FRAGMENT })
  const probeOf = (carry: Carry) =>
    renderProbe(
      carry === 'query' ? `/api/render?cb=${EVALUATED}` : '/api/render',
      carry === 'body' ? { t: FRAGMENT, cb: EVALUATED } : { t: FRAGMENT },
    )
  const planesOf = (arm: CustodyArm, planes: Planes): readonly string[] => {
    switch (planes) {
      case 'sealed':
        return sealedPlanes(arm)
      case 'body_only':
        return [arm.fact.requestBody ?? '']
      case 'fragment_body':
        return [...sealedPlanes(arm).filter(t => t !== arm.fact.requestBody), fragmentBody]
      case 'sealed_plus_extra':
        return [...sealedPlanes(arm), 'x-forwarded-plane']
    }
  }

  test('a rejecting FP case on evaluator.ts with a sealed-planes clean twin', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    assert.ok(corpus.covers.files.includes('src/server/kernel/causal/evaluator.ts'))
    assert.equal((read(`tests/parity/pin-signatures/${CASE}.json`) as { id: string }).id, CASE)
    const pins = corpus.causalWiringPins
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length)
    assert.ok(pins.some(p => p.side === 'tp' && p.expected.confirmed))
    assert.ok(
      pins.filter(p => p.side === 'fp' && p.expected.reason === 'effect_planes_unsealed').length >=
        3,
    )
  })

  for (const pin of corpus.causalWiringPins) {
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const s = probeOf(pin.carry)
      const arm = s.arms[0]!
      const r = evaluateCausalProof(
        spec(arm, { kind: 'blind_exec', input: blind(true, planesOf(arm, pin.planes)) }),
        s.p,
      )
      if (pin.expected.confirmed) assert.ok(r.ok, JSON.stringify(r))
      else rejected(r, pin.expected.rejectCode!, pin.expected.reason!)
    })
  }
})
