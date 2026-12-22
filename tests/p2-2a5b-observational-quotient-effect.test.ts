/**
 * @kernel
 * P2-2A-5b: the zero-hub `observational_quotient` causal effect leaf. Two repeated baselines then two nested ABBA
 * true / false pairs confirm on the HTTP plane (`base ≈ true ≠ false`), the sealed `db_wire_ast` envelope plane
 * (canary in raw command text, AST skeleton changed) and the per-arm `(pre, post)` snapshot plane (row delta
 * homomorphism); every ported query-differential guard, a bound-param-only wire command, a missing correlation id, a
 * missing origin quiescence, a non-2xx arm and an `ambiguous` (volatile) relation reject with a typed miss.
 * All fixtures are synthetic (a generic `app-a` item search; per-arm snapshot rows are host-reset between arms).
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  LabPhysicalSensorRecord,
  OrderEpochId,
} from '../src/server/core/ports/kernel-host-ports.ts'
import type { EffectContext } from '../src/server/kernel/causal/effects/effect-module-contract.ts'
import { CAUSAL_EFFECT_REGISTRY } from '../src/server/kernel/causal/effects/generated-effects-index.ts'
import {
  evaluateObservationalQuotientEffect,
  type ObservationalQuotientInput,
  type ObservationalQuotientResult,
  type QuotientArmName,
} from '../src/server/kernel/causal/effects/observational-quotient-effect.ts'
import type { DbRowObservation, HostDbRowSnapshotFact } from '../src/server/host-db-snapshot-log.ts'

type Draft<T> = T extends string | number | boolean | bigint | null
  ? T
  : { -readonly [K in keyof T]: Draft<T[K]> }
type Input = Draft<ObservationalQuotientInput>
type Plane = 'http' | 'wire' | 'snap'
type WireRecord = Draft<Extract<LabPhysicalSensorRecord, { kind: 'db_wire_ast' }>>

const EPOCH = 'epoch-2a5b' as OrderEpochId
const NAMES: readonly QuotientArmName[] = [
  'base_1',
  'base_2',
  'true_1',
  'false_1',
  'true_2',
  'false_2',
]
const INJECTED = ['true_1', 'false_1', 'true_2', 'false_2'] as const
const CANARY = {
  true_1: '6f1c2a9d4b7e03a58c1f6d2e9b4a7c30',
  false_1: '0d9e8c7b6a5f4e3d2c1b0a9f8e7d6c5b',
  true_2: 'a1b2c3d4e5f60718293a4b5c6d7e8f90',
  false_2: '5e4d3c2b1a0f9e8d7c6b5a4f3e2d1c0b',
} as const
/**
 * Observational-plane operands (`http`, `snap`): each round's true / false pair is one word-token, character and
 * operator-pattern multiset (`x.y` vs `y.x` over fresh words, as the host minter), carrying the baseline verbatim.
 */
const SLOT: Record<QuotientArmName, string> = {
  base_1: 'widget',
  base_2: 'widget',
  true_1: 'widget~k3q.m7z~k3q.m7z',
  false_1: 'widget~k3q.m7z~m7z.k3q',
  true_2: 'widget~p4r.n8s~p4r.n8s',
  false_2: 'widget~p4r.n8s~n8s.p4r',
}
/** Host-minted round canaries of the observational planes: the fresh words each round's operands add (synthetic). */
const ROUND_CANARIES = {
  round_1: { kind: 'host_minted', value: 'k3q.m7z', entropyBits: 128 },
  round_2: { kind: 'host_minted', value: 'p4r.n8s', entropyBits: 128 },
} as const
/** Wire-plane operands: every injected arm carries its own host-minted canary (distinct by design). */
const WIRE_SLOT: Record<QuotientArmName, string> = {
  base_1: 'widget',
  base_2: 'widget',
  true_1: `widget-${CANARY.true_1}-p1`,
  false_1: `widget-${CANARY.false_1}-p0`,
  true_2: `widget-${CANARY.true_2}-p1`,
  false_2: `widget-${CANARY.false_2}-p0`,
}
const sha = (s: string): string => createHash('sha256').update(s, 'utf8').digest('hex')
const isTrueLike = (n: QuotientArmName): boolean => !n.startsWith('false')
const row = (value: string): Draft<DbRowObservation> => ({
  table: 'items',
  pk: '1',
  presence: 'present',
  owner: { kind: 'no_owner_fk' },
  cells: [{ column: 'status', valueClass: 'text', value: { kind: 'text', spelling: value } }],
})

/** One confirming scenario: `base_1 < base_2 < t1 < f1 < f2 < t2`, each arm bracketed by its own pre / post read. */
function build(plane: Plane): { input: Input; probeId: string } {
  let order = 0
  const arms = {} as Input['arms']
  const snaps = {} as Record<
    QuotientArmName,
    { pre: Draft<HostDbRowSnapshotFact>; post: Draft<HostDbRowSnapshotFact> }
  >
  const records: WireRecord[] = []
  const snap = (phase: string, rows: Draft<DbRowObservation>[]): Draft<HostDbRowSnapshotFact> => {
    order += 1
    return {
      snapshotId: `s-${order}-${phase}`,
      epochId: 'db-epoch',
      span: { startOrder: order, endOrder: order },
      catalogDigest: 'cat',
      tables: ['items'],
      capture: { kind: 'complete', rows, rowCount: rows.length, digest: `d${order}` },
      hostSignature: 'sig',
    }
  }
  const sendOrder: QuotientArmName[] = [
    'base_1',
    'base_2',
    'true_1',
    'false_1',
    'false_2',
    'true_2',
  ]
  for (const n of sendOrder) {
    const pre = snap('pre', [row('open')])
    const start = ++order
    const injected = n !== 'base_1' && n !== 'base_2'
    records.push({
      kind: 'db_wire_ast',
      hostOrder: ++order,
      orderEpochId: EPOCH,
      monotonicNs: String(1_000 + order),
      timestampMs: order,
      peer: { kind: 'host_observer' },
      content: { kind: 'digest', sha256: 'e'.repeat(64), bytes: 64 },
      watchedSecretDigests: [],
      rawCommandCanaryDigests: injected ? [sha(CANARY[n as (typeof INJECTED)[number]])] : [],
      requestCorrelationId: `x-${n}`,
      normalizedAstSkeletonHash: injected ? 'skel-injected' : 'skel-base',
      boundParamCount: injected ? 0 : 1,
    })
    const end = ++order
    arms[n] = {
      exchangeId: `x-${n}`,
      span: { orderEpochId: EPOCH, startOrder: start, endOrder: end },
      request: {
        kind: 'decoded',
        method: 'GET',
        route: '/api/items',
        operation: '',
        leaves: [
          { path: 'page', value: '1' },
          { path: 'q', value: (plane === 'wire' ? WIRE_SLOT : SLOT)[n] },
        ],
      },
      response: {
        kind: 'whole',
        status: 200,
        text: isTrueLike(n) ? '{"items":[1]}' : '{"items":[]}',
      },
    }
    const post = snap('post', [row(isTrueLike(n) ? 'closed' : 'open')])
    snaps[n] = { pre, post }
  }
  const p: Input['plane'] =
    plane === 'http'
      ? { kind: 'http_abba', operandCanaries: { ...ROUND_CANARIES } }
      : plane === 'wire'
        ? {
            kind: 'db_wire_ast_diff',
            epoch: EPOCH,
            envelope: { orderEpochId: EPOCH, status: 'complete', records },
            canaries: Object.fromEntries(
              INJECTED.map(n => [n, { kind: 'host_minted', value: CANARY[n], entropyBits: 128 }]),
            ) as Extract<Input['plane'], { kind: 'db_wire_ast_diff' }>['canaries'],
          }
        : {
            kind: 'db_snapshot_diff',
            originQuiesce: {
              kind: 'broker_origin_quiesced',
              uncertainEpoch: false,
              foreignMutationsInWindow: 0,
              ownMutatingExchanges: 6,
              epochDelta: 6,
              windowStartOrder: 0,
              windowEndOrder: order + 1,
            },
            snapshots: snaps,
            operandCanaries: { ...ROUND_CANARIES },
          }
  return { input: { slot: 'q', arms, plane: p }, probeId: 'x-true_2' }
}

const run = (
  plane: Plane,
  edit: (i: Input) => void = () => {},
  probe?: string,
): ObservationalQuotientResult => {
  const { input, probeId } = build(plane)
  edit(input)
  return evaluateObservationalQuotientEffect(probe ?? probeId, input)
}
const reason = (r: ObservationalQuotientResult): string => (r.ok ? 'confirmed' : r.unsat.reason)
const expectReject = (r: ObservationalQuotientResult, code: string, why: string): void => {
  assert.equal(r.ok, false, why)
  if (!r.ok) {
    assert.equal(r.rejectCode, code)
    assert.equal(r.unsat.primitive, 'observational_quotient')
  }
}
const req = (i: Input, n: QuotientArmName) => {
  const r = i.arms[n].request
  assert.equal(r.kind, 'decoded')
  return r as Extract<typeof r, { kind: 'decoded' }>
}
const setSlot = (i: Input, n: QuotientArmName, value: string): void => {
  req(i, n).leaves[1]!.value = value
}
const wire = (i: Input) => i.plane as Extract<Input['plane'], { kind: 'db_wire_ast_diff' }>
const snapPlane = (i: Input) => i.plane as Extract<Input['plane'], { kind: 'db_snapshot_diff' }>
const recordOf = (i: Input, n: QuotientArmName): WireRecord =>
  wire(i).envelope.records.find(
    r => r.kind === 'db_wire_ast' && r.requestCorrelationId === `x-${n}`,
  ) as WireRecord

describe('observational_quotient: positive confirmations', () => {
  for (const plane of ['http', 'wire', 'snap'] as const)
    test(`${plane} plane confirms`, () => assert.equal(reason(run(plane)), 'confirmed'))

  test('wire plane discharges the canary entropy; http / snapshot carry none', () => {
    const w = run('wire')
    const h = run('http')
    assert.ok(w.ok && w.entropyBits === 128)
    assert.ok(h.ok && h.entropyBits === 0)
  })

  test('mirror nesting (f1 < t1 < t2 < f2) confirms', () => {
    const r = run('http', i => {
      const [t1, f1, t2, f2] = (['true_1', 'false_1', 'true_2', 'false_2'] as const).map(
        n => i.arms[n].span,
      )
      const swap = (x: typeof t1, y: typeof t1) => {
        const [s, e] = [x!.startOrder, x!.endOrder]
        ;[x!.startOrder, x!.endOrder] = [y!.startOrder, y!.endOrder]
        ;[y!.startOrder, y!.endOrder] = [s, e]
      }
      swap(t1, f1) // f1 < t1 < f2 < t2
      swap(f2, t2) // f1 < t1 < t2 < f2
    })
    assert.equal(reason(r), 'confirmed')
  })

  test('registry dispatches the discovered module for the probe arm', () => {
    const { input, probeId } = build('http')
    const mod = CAUSAL_EFFECT_REGISTRY.observational_quotient
    assert.equal(mod.boundary, 'dimension')
    const ctx = { probe: { fact: { exchangeId: probeId } } } as unknown as EffectContext
    assert.ok(mod.evaluate(ctx, input).ok)
  })
})

describe('observational_quotient: ported query-differential guards (clean twins reject)', () => {
  test('base_1 < base_2 < ABBA causal ordering', () => {
    expectReject(
      run('http', i => {
        const [b1, b2] = [i.arms.base_1.span, i.arms.base_2.span]
        ;[b1.startOrder, b1.endOrder, b2.startOrder, b2.endOrder] = [
          b2.startOrder,
          b2.endOrder,
          b1.startOrder,
          b1.endOrder,
        ]
      }),
      'causal_boundary_uncontrolled',
      'baselines out of order',
    )
    expectReject(
      run('http', i => {
        i.arms.true_1.span.startOrder = 0 // true_1 sent before the baselines
      }),
      'causal_boundary_uncontrolled',
      'ABBA before baselines',
    )
    const r = run('http', i => {
      const [f2, t2] = [i.arms.false_2.span, i.arms.true_2.span]
      ;[f2.startOrder, f2.endOrder, t2.startOrder, t2.endOrder] = [
        t2.startOrder,
        t2.endOrder,
        f2.startOrder,
        f2.endOrder,
      ]
    })
    assert.equal(reason(r), 'arms_not_ordered') // t1 < f1 < t2 < f2: not nested
  })
  test('operation_unbound', () => {
    const r = run('http', i => void (req(i, 'false_1').operation = 'deleteItem'))
    assert.equal(reason(r), 'operation_unbound')
  })
  test('route_mismatch', () => {
    const r = run('http', i => void (req(i, 'true_2').route = '/api/items/other'))
    assert.equal(reason(r), 'route_mismatch')
  })
  test('requestContradicted', () => {
    const r = run('http', i => void (i.arms.false_2.request = { kind: 'contradicted' }))
    assert.equal(reason(r), 'request_contradicted')
    expectReject(r, 'causal_spec_malformed', 'two readings')
  })
  test('same_request_arms', () => {
    const r = run('http', i => setSlot(i, 'false_1', SLOT.true_1))
    assert.equal(reason(r), 'same_request_arms')
  })
  test('true_arm_replays_baseline', () => {
    const r = run('http', i => setSlot(i, 'true_2', SLOT.base_1))
    assert.equal(reason(r), 'true_arm_replays_baseline')
  })
  test('false_arm_error', () => {
    const r = run('http', i => {
      i.arms.false_1.response = { kind: 'whole', status: 500, text: 'error' }
      i.arms.false_2.response = { kind: 'whole', status: 500, text: 'error' }
    })
    assert.equal(reason(r), 'false_arm_error')
  })
  test('ambiguous !== differs: volatile baselines / repeats are never credited', () => {
    const vb = run(
      'http',
      i =>
        void (i.arms.base_2.response = { kind: 'whole', status: 200, text: '{"items":[1],"t":2}' }),
    )
    assert.equal(reason(vb), 'ambiguous_baseline_volatile')
    const vr = run(
      'http',
      i => void (i.arms.false_2.response = { kind: 'whole', status: 200, text: '{"items":[2]}' }),
    )
    assert.equal(reason(vr), 'ambiguous_repeat_volatile')
    const same = run('http', i => {
      for (const n of ['false_1', 'false_2'] as const)
        i.arms[n].response = { kind: 'whole', status: 200, text: '{"items":[1]}' }
    })
    assert.equal(reason(same), 'false_arm_not_differs')
    const echo = run(
      'http',
      i => void (i.arms.true_1.response = { kind: 'whole', status: 200, text: SLOT.true_1 }),
    )
    assert.equal(echo.ok, false, 'a true arm echoing its slot is not baseline-equivalent')
  })
  test('duplicate / foreign probe and truncated planes fail closed', () => {
    assert.equal(reason(run('http', () => {}, 'x-base_1')), 'effect_omits_probe')
    assert.equal(
      reason(run('http', i => void (i.arms.true_1.exchangeId = 'x-base_1'))),
      'duplicate_exchange',
    )
    assert.equal(
      reason(run('http', i => void (i.arms.true_1.response = { kind: 'truncated' }))),
      'response_truncated',
    )
    assert.equal(
      reason(run('http', i => void (req(i, 'true_1').leaves[0]!.value = '2'))),
      'slot_variance',
    )
  })
})

describe('observational_quotient: db_wire_ast_diff plane seals', () => {
  test('bound-param-only command (canary never in raw command text) rejects', () => {
    const r = run('wire', i => {
      for (const n of INJECTED) recordOf(i, n).rawCommandCanaryDigests = []
    })
    assert.equal(reason(r), 'baseline_is_bound_param')
  })
  test('missing requestCorrelationId match rejects', () => {
    const r = run('wire', i => void (recordOf(i, 'true_1').requestCorrelationId = ''))
    assert.equal(reason(r), 'db_wire_uncorrelated')
  })
  test('truncated envelope, unread record and orderEpochId mismatch fail closed', () => {
    assert.equal(
      reason(run('wire', i => void (wire(i).envelope.status = 'truncated'))),
      'sensor_envelope_truncated',
    )
    assert.equal(
      reason(
        run(
          'wire',
          i => void (recordOf(i, 'false_1').content = { kind: 'unread', reason: 'oversized' }),
        ),
      ),
      'sensor_record_unread',
    )
    assert.equal(
      reason(run('wire', i => void (recordOf(i, 'true_2').orderEpochId = 'other' as OrderEpochId))),
      'sensor_epoch_mismatch',
    )
  })
  test('unchanged AST skeleton, cross-talk and model-supplied canaries reject', () => {
    assert.equal(
      reason(
        run(
          'wire',
          i => void INJECTED.forEach(n => (recordOf(i, n).normalizedAstSkeletonHash = 'skel-base')),
        ),
      ),
      'wire_ast_unchanged',
    )
    assert.equal(
      reason(
        run(
          'wire',
          i => void recordOf(i, 'true_1').rawCommandCanaryDigests.push(sha(CANARY.false_1)),
        ),
      ),
      'canary_cross_talk',
    )
    assert.equal(
      reason(run('wire', i => void (wire(i).canaries.true_1 = { kind: 'model_supplied' }))),
      'canary_not_host_minted',
    )
  })
})

describe('observational_quotient: db_snapshot_diff plane seals', () => {
  test('missing originQuiesce rejects', () => {
    const r = run('snap', i => void (snapPlane(i).originQuiesce.kind = 'unquiesced'))
    expectReject(r, 'causal_boundary_uncontrolled', 'unquiesced origin')
    assert.equal(reason(r), 'origin_not_quiesced')
  })
  test('non-2xx arm rejects', () => {
    const r = run(
      'snap',
      i => void (i.arms.true_2.response = { kind: 'whole', status: 302, text: '' }),
    )
    assert.equal(reason(r), 'true_arm_error')
    const b = run(
      'snap',
      i => void (i.arms.base_1.response = { kind: 'whole', status: 404, text: '' }),
    )
    assert.equal(reason(b), 'baseline_error')
  })
  test('ambiguous / non-homomorphic deltas and unbound brackets reject', () => {
    const vol = run(
      'snap',
      i =>
        void (snapPlane(i).snapshots.base_2.post.capture = {
          kind: 'complete',
          rows: [row('archived')],
          rowCount: 1,
          digest: 'z',
        }),
    )
    assert.equal(reason(vol), 'ambiguous_baseline_volatile')
    const flat = run('snap', i => {
      for (const n of ['false_1', 'false_2'] as const)
        snapPlane(i).snapshots[n].post.capture = {
          kind: 'complete',
          rows: [row('closed')],
          rowCount: 1,
          digest: 'z',
        }
    })
    assert.equal(reason(flat), 'false_arm_not_differs')
    const trunc = run(
      'snap',
      i =>
        void (snapPlane(i).snapshots.true_1.post.capture = {
          kind: 'truncated',
          cause: 'row_ceiling',
        }),
    )
    assert.equal(reason(trunc), 'snapshot_truncated')
    const late = run(
      'snap',
      i => void (snapPlane(i).snapshots.true_1.pre = snapPlane(i).snapshots.true_1.post),
    )
    assert.equal(reason(late), 'snapshot_bracket_unbound')
  })
})

describe('observational_quotient: R3-05 FP parity pin replay', () => {
  interface PinExchange {
    readonly id: string
    readonly method: string
    readonly pathAndQuery: string
    readonly status: number
    readonly body: string
  }
  interface Pin {
    readonly expected: { readonly confirmed: boolean }
    readonly exchanges: readonly PinExchange[]
  }
  const loadPin = (id: string): Pin =>
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8')) as Pin
  const pin = loadPin('r305-p2-2a5b-observational-quotient-fp')
  const operandPin = loadPin('r305-p2-2a5b-oq-operand-control-c25f60ed4b54-fp')
  const phrasePin = loadPin('r305-p2-2a5b-oq-phrase-search-fresh-fp')
  const ID: Record<QuotientArmName, string> = {
    base_1: 'b1',
    base_2: 'b2',
    true_1: 't1',
    false_1: 'f1',
    true_2: 't2',
    false_2: 'f2',
  }
  /** The pin's recorded exchanges in send order (array index = host order), decoded once through `URL`. */
  const fromPin = (
    edit: (byId: Map<string, Draft<PinExchange>>) => void = () => {},
    from: Pin = pin,
  ): Input => {
    const byId = new Map(from.exchanges.map(e => [e.id, { ...e } as Draft<PinExchange>]))
    edit(byId)
    const order = from.exchanges.map(e => e.id)
    const arms = Object.fromEntries(
      NAMES.map(n => {
        const e = byId.get(ID[n])!
        const url = new URL(e.pathAndQuery, 'http://app-a.test')
        const at = 2 * order.indexOf(e.id) + 1
        return [
          n,
          {
            exchangeId: e.id,
            span: { orderEpochId: EPOCH, startOrder: at, endOrder: at },
            request: {
              kind: 'decoded',
              method: e.method,
              route: url.pathname,
              operation: '',
              leaves: [...url.searchParams].map(([path, value]) => ({ path, value })),
            },
            response: { kind: 'whole', status: e.status, text: e.body },
          },
        ]
      }),
    ) as Input['arms']
    return {
      slot: 'q',
      arms,
      plane: { kind: 'http_abba', operandCanaries: { ...ROUND_CANARIES } },
    }
  }

  test('volatile repeated baselines reject ambiguous_baseline_volatile (pin expects confirmed=false)', () => {
    assert.equal(pin.expected.confirmed, false)
    const r = evaluateObservationalQuotientEffect('t2', fromPin())
    expectReject(r, 'causal_effect_unwitnessed', 'volatile baselines')
    assert.equal(reason(r), 'ambiguous_baseline_volatile')
  })
  test('operand-control pin: a clean token search rejects operand_token_asymmetry (pin expects confirmed=false)', () => {
    assert.equal(operandPin.expected.confirmed, false)
    const r = evaluateObservationalQuotientEffect(
      't2',
      fromPin(() => {}, operandPin),
    )
    expectReject(r, 'causal_boundary_uncontrolled', 'a token search splits asymmetric operands')
    assert.equal(reason(r), 'operand_token_asymmetry')
  })
  test('phrase-search pin: symmetric operands adding stored words reject operand_not_host_fresh (pin expects confirmed=false)', () => {
    assert.equal(phrasePin.expected.confirmed, false)
    const r = evaluateObservationalQuotientEffect(
      't2',
      fromPin(() => {}, phrasePin),
    )
    expectReject(
      r,
      'causal_boundary_uncontrolled',
      'an order-sensitive search splits the permutation',
    )
    assert.equal(reason(r), 'operand_not_host_fresh')
  })
  const agreeing = (byId: Map<string, Draft<PinExchange>>): void =>
    void (byId.get('b2')!.body = byId.get('b1')!.body)
  test("agreeing baselines over the pin's asymmetric operands (`>=` vs `=`) reject operand_token_asymmetry", () => {
    const r = evaluateObservationalQuotientEffect('t2', fromPin(agreeing))
    expectReject(r, 'causal_boundary_uncontrolled', 'an adjacency filter splits the arms')
    assert.equal(reason(r), 'operand_token_asymmetry')
  })
  test('vulnerable twin: agreeing baselines over symmetric operands confirm', () => {
    const r = evaluateObservationalQuotientEffect(
      't2',
      fromPin(byId => {
        agreeing(byId)
        for (const [id, q] of [
          ['t1', 'lamp~k3q.m7z~k3q.m7z'],
          ['f1', 'lamp~k3q.m7z~m7z.k3q'],
          ['f2', 'lamp~p4r.n8s~n8s.p4r'],
          ['t2', 'lamp~p4r.n8s~p4r.n8s'],
        ] as const)
          byId.get(id)!.pathAndQuery = `/api/v1/catalog?q=${encodeURIComponent(q)}`
      }),
    )
    assert.equal(reason(r), 'confirmed')
  })
})

describe('observational_quotient: operand control on the observational planes (post-merge R3-05 P0)', () => {
  const withSlots = (slots: Partial<Record<QuotientArmName, string>>) => (i: Input) => {
    for (const [n, value] of Object.entries(slots)) setSlot(i, n as QuotientArmName, value)
  }
  /** A clean token search: true arms add a word every baseline item carries, false arms one no item carries. */
  const SEARCH_TOKEN = withSlots({
    true_1: 'widget blue',
    false_1: 'widget zq7x',
    true_2: 'widget steel',
    false_2: 'widget pq4w',
  })
  /** A clean label write that case-folds: true arms are case variants of the baseline, false arms another word. */
  const CASE_FOLD_WORD = withSlots({
    true_1: 'WIDGET',
    false_1: 'gadget',
    true_2: 'Widget',
    false_2: 'gizmo',
  })
  /** Case variants with a symmetric (permuted) false twin: only a normalizer collapses true onto the baseline. */
  const CASE_FOLD_PERMUTED = withSlots({
    base_1: 'x7k.q2m',
    base_2: 'x7k.q2m',
    true_1: 'X7K.Q2M',
    false_1: 'Q2M.X7K',
    true_2: 'X7k.Q2m',
    false_2: 'Q2m.X7k',
  })
  for (const plane of ['http', 'snap'] as const) {
    test(`${plane}: asymmetric true / false operands reject operand_token_asymmetry`, () => {
      for (const edit of [SEARCH_TOKEN, CASE_FOLD_WORD]) {
        const r = run(plane, edit)
        expectReject(
          r,
          'causal_boundary_uncontrolled',
          'a token search / case fold splits the arms',
        )
        assert.equal(reason(r), 'operand_token_asymmetry')
      }
    })
    test(`${plane}: symmetric operands that do not carry the baseline reject baseline_not_carried`, () => {
      const r = run(plane, CASE_FOLD_PERMUTED)
      expectReject(
        r,
        'causal_boundary_uncontrolled',
        'a case-folding normalizer collapses true onto base',
      )
      assert.equal(reason(r), 'baseline_not_carried')
    })
    test(`${plane}: a query-DSL baseline carrier rejects intentional_query_dsl_slot`, () => {
      const dsl = 'tag:new tag:sale'
      const r = run(
        plane,
        withSlots({
          base_1: dsl,
          base_2: dsl,
          true_1: `${dsl}~k3q.m7z~k3q.m7z`,
          false_1: `${dsl}~k3q.m7z~m7z.k3q`,
          true_2: `${dsl}~p4r.n8s~p4r.n8s`,
          false_2: `${dsl}~p4r.n8s~n8s.p4r`,
        }),
      )
      assert.equal(reason(r), 'intentional_query_dsl_slot')
    })
  }
  test('registry dispatch rejects the clean search twin too', () => {
    const { input, probeId } = build('http')
    SEARCH_TOKEN(input)
    const ctx = { probe: { fact: { exchangeId: probeId } } } as unknown as EffectContext
    assert.equal(CAUSAL_EFFECT_REGISTRY.observational_quotient.evaluate(ctx, input).ok, false)
  })
  test('plane defects keep their own reason ahead of operand control', () => {
    const r = run('http', i => {
      SEARCH_TOKEN(i)
      i.arms.base_2.response = { kind: 'whole', status: 200, text: '{"items":[1],"t":2}' }
    })
    assert.equal(reason(r), 'ambiguous_baseline_volatile')
  })
  test('wire plane keeps per-arm canaries (its witness is the raw-command AST change)', () => {
    assert.equal(reason(run('wire')), 'confirmed')
  })
  /** An order-sensitive phrase search: each round adds stored words in title order (true) or permuted (false). */
  const PHRASE_SEARCH = withSlots({
    base_1: 'desk',
    base_2: 'desk',
    true_1: 'desk lamp brass',
    false_1: 'desk brass lamp',
    true_2: 'desk lamp brass shade',
    false_2: 'desk lamp shade brass',
  })
  for (const plane of ['http', 'snap'] as const) {
    test(`${plane}: symmetric operands adding non-canary words reject operand_not_host_fresh`, () => {
      const r = run(plane, PHRASE_SEARCH)
      expectReject(r, 'causal_boundary_uncontrolled', 'a phrase search splits the permutation')
      assert.equal(reason(r), 'operand_not_host_fresh')
      // A canary word missing from the operands, or one extra non-canary word, is not host-fresh either.
      const partial = run(plane, i => {
        const c = i.plane as Extract<Input['plane'], { kind: 'http_abba' | 'db_snapshot_diff' }>
        c.operandCanaries.round_1 = { kind: 'host_minted', value: 'k3q.m7z.v5w', entropyBits: 128 }
      })
      assert.equal(reason(partial), 'operand_not_host_fresh')
      // A non-canary word placed differently in the two operands splits them beyond the canary order (both planes).
      const moved = withSlots({
        true_1: 'widget~lamp~k3q.m7z~k3q.m7z',
        false_1: 'widget~k3q.m7z~m7z.k3q~lamp',
      })
      assert.equal(reason(run(plane, moved)), 'operand_not_host_fresh')
      // One extra non-canary word at one position in both operands (a boolean pair's `AND`): the HTTP plane's masked
      // rule credits it (only the canary order splits the arms); the snapshot plane's exact rule does not.
      const extra = withSlots({
        true_1: 'widget~k3q.m7z~k3q.m7z~lamp',
        false_1: 'widget~k3q.m7z~m7z.k3q~lamp',
      })
      const want = plane === 'http' ? 'confirmed' : 'operand_not_host_fresh'
      assert.equal(reason(run(plane, extra)), want)
      // The two rounds' canaries share a word: not pairwise-fresh.
      const shared = run(plane, i => {
        const c = i.plane as Extract<Input['plane'], { kind: 'http_abba' | 'db_snapshot_diff' }>
        c.operandCanaries.round_2 = { kind: 'host_minted', value: 'p4r.k3q', entropyBits: 128 }
        setSlot(i, 'true_2', 'widget~p4r.k3q~p4r.k3q')
        setSlot(i, 'false_2', 'widget~p4r.k3q~k3q.p4r')
      })
      assert.equal(reason(shared), 'operand_not_host_fresh')
    })
    test(`${plane}: a model-supplied or narrow round canary rejects`, () => {
      const canaries = (i: Input) =>
        (i.plane as Extract<Input['plane'], { kind: 'http_abba' | 'db_snapshot_diff' }>)
          .operandCanaries
      const model = run(plane, i => void (canaries(i).round_2 = { kind: 'model_supplied' }))
      assert.equal(reason(model), 'canary_not_host_minted')
      const narrow = run(plane, i => {
        canaries(i).round_1 = { kind: 'host_minted', value: 'k3q.m7z', entropyBits: 15 }
      })
      assert.equal(reason(narrow), 'canary_entropy_too_narrow')
      // The 127-bit floor binds the snapshot plane only; an HTTP boolean-pair round clears the 16-bit round floor.
      const draw = run(plane, i => {
        canaries(i).round_1 = { kind: 'host_minted', value: 'k3q.m7z', entropyBits: 30 }
      })
      assert.equal(reason(draw), plane === 'http' ? 'confirmed' : 'canary_entropy_too_narrow')
      const inBase = run(plane, i => {
        canaries(i).round_1 = { kind: 'host_minted', value: 'widget.k3q.m7z', entropyBits: 128 }
      })
      assert.equal(reason(inBase), 'operand_not_host_fresh')
    })
  }
})
