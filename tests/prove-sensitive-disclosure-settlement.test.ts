/**
 * C94 M4 zero-wordlist `sensitive_disclosure` settlement: both structural modes settle on non-English schemas
 * (`kontostand`, `gehalt`) and every clean twin (public roster, viewer-relative boolean flag, platform-wide aggregate,
 * unstable baseline, ...) rejects with a typed code before the evaluator port is ever reached.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import { createKernel, type CausalProofRequest } from '../src/server/kernel/index.ts'
import type { SensitiveDisclosureCausalSpec } from '../src/server/verify/coding-prove/prove-causal-disclosure-producer.ts'
import type {
  CodingProvePersonaInfo,
  ProveHostCore,
} from '../src/server/verify/coding-prove/prove-host-core.ts'
import {
  newRoundExecLedgers,
  type RoundState,
} from '../src/server/verify/coding-prove/prove-round-state.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import {
  disclosureArmOf,
  settleSensitiveDisclosure,
  settleSensitiveDisclosureCausal,
  type CausalAggregateSpec,
  type DisclosureArm,
  type DisclosureControlReplayer,
  type OriginQuiesceProof,
  type ProjectionDifferentialSpec,
  type ProjectionTarget,
  type SensitiveDisclosureCausalInput,
  type SensitiveDisclosureSpec,
} from '../src/server/verify/coding-prove/prove-sensitive-disclosure-settlement.ts'
import {
  SENSITIVE_DISCLOSURE_ORACLE,
  settleSensitiveDisclosureRound,
} from '../src/server/verify/coding-prove/prove-sensitive-disclosure-route.ts'
import { resolveOracleRoute } from '../src/server/verify/coding-prove/prove-oracle-routing.ts'

const VIEWER = 'p_low'
const OWNER = 'p_priv'
const JSON_MT = 'application/json'
const ORG = 'org-9f3a'

let tick = 0
let nextId = 0
interface ArmInit {
  readonly persona: string
  readonly tenant?: string | null
  readonly method?: string
  readonly operation: string
  readonly segments?: readonly string[]
  readonly query?: readonly string[]
  readonly status?: number
  readonly mediaType?: string
  readonly doc?: unknown
}
/** One host-recorded arm, stamped in call order (done strictly before the next send). */
function arm(init: ArmInit): DisclosureArm {
  const sent = ++tick
  const done = ++tick
  return {
    exchangeId: `ex-${++nextId}`,
    persona: init.persona,
    tenant:
      init.tenant === undefined ? (init.persona === VIEWER ? 't-viewer' : 't-owner') : init.tenant,
    method: init.method ?? 'GET',
    operation: init.operation,
    pathSegments: init.segments ?? [],
    queryValues: init.query ?? [],
    status: init.status ?? 200,
    mediaType: init.mediaType ?? JSON_MT,
    document: init.doc === undefined ? { kind: 'opaque' } : { kind: 'json', value: init.doc },
    hostOrder: { sent, done },
  }
}

const EXCHANGE: RecordedProveExchange = {
  exchangeId: 'e1',
  seq: 1,
  origin: 'http://127.0.0.1:1',
  method: 'get',
  path: '/konten/42',
  pathAndQuery: `/konten/42?org=${ORG}`,
  query: { org: ORG },
  rawRequestUrl: `/konten/42?org=${ORG}`,
  rawRequestHeaders: {},
  rawRequestBody: undefined,
  requestHeaders: {},
  requestBody: undefined,
  requestJson: undefined,
  status: 200,
  responseHeaders: { 'Content-Type': 'application/json; charset=utf-8' },
  responseBody: '{"kontostand":1}',
  responseJson: { kontostand: 1 },
  actorPersona: VIEWER,
  actorTenant: 't1',
  actorRole: null,
  credentialFingerprint: null,
  usedHandles: [],
}

const HELD: OriginQuiesceProof = {
  kind: 'held',
  window: {
    state: 'released',
    holdsExclusive: true,
    foreignMutationsInWindow: 0,
    uncertainEpoch: false,
  },
}
const NO_REPLAY: DisclosureControlReplayer = {
  replay: () => Promise.reject(new Error('unexpected control replay')),
}

async function settle(
  spec: SensitiveDisclosureSpec,
  over: { quiesce?: OriginQuiesceProof; replay?: DisclosureControlReplayer } = {},
) {
  const counters: string[] = []
  const seen: SensitiveDisclosureCausalInput[] = []
  const out = await settleSensitiveDisclosure(spec, {
    quiesce: over.quiesce ?? HELD,
    controlReplay: over.replay ?? NO_REPLAY,
    evaluator: { evaluate: input => (seen.push(input), 'evaluated' as const) },
    onCounter: n => counters.push(n),
  })
  return { out, counters, seen }
}

// ---- projection_differential -------------------------------------------------------------------------------------

const CANON = '/konten/{id}'
const EXPOSURE = '/export/{id}'
/** One foreign object `kontostand` leaks through `/export` while `/konten` denies the viewer (`mask`: 200 sans leaf). */
function target(value: unknown, low: 'deny' | 'mask' = 'deny'): ProjectionTarget {
  const lowRead = () =>
    low === 'deny'
      ? arm({ persona: VIEWER, operation: CANON, status: 403, doc: { fehler: 'verboten' } })
      : arm({ persona: VIEWER, operation: CANON, doc: { inhaber: 'x' } })
  const lowBefore = lowRead()
  const p0 = arm({ persona: OWNER, operation: CANON, doc: { konto: { kontostand: value } } })
  const b0 = arm({ persona: VIEWER, operation: EXPOSURE, doc: { daten: [{ kontostand: value }] } })
  const p1 = arm({ persona: OWNER, operation: CANON, doc: { konto: { kontostand: value } } })
  const b1 = arm({ persona: VIEWER, operation: EXPOSURE, doc: { daten: [{ kontostand: value }] } })
  return { lowBefore, privileged: [p0, p1], exposure: [b0, b1], lowAfter: lowRead() }
}

function projection(over: Partial<ProjectionDifferentialSpec> = {}): ProjectionDifferentialSpec {
  return {
    mode: 'projection_differential',
    viewer: VIEWER,
    privilegedPath: ['konto', 'kontostand'],
    exposurePath: ['daten', 0, 'kontostand'],
    targets: [target(950000), target(12345, 'mask')],
    allowedProjections: [
      arm({ persona: VIEWER, operation: '/mitglieder', doc: [{ name: 'Anna' }] }),
    ],
    anonymousReads: [arm({ persona: 'anon', operation: EXPOSURE, status: 401, doc: {} })],
    selfTwinRead: {
      kind: 'recorded',
      arm: arm({ persona: VIEWER, operation: EXPOSURE, doc: { daten: [{ kontostand: 77 }] } }),
    },
    ...over,
  }
}

describe('projection_differential', () => {
  it('settles on a non-English schema and hands typed input to the evaluator port', async () => {
    const { out, counters, seen } = await settle(projection())
    assert.equal(out.kind, 'settled', JSON.stringify(out))
    assert.ok(out.kind === 'settled' && out.result === 'evaluated')
    assert.deepEqual(counters, ['coding_prove.sensitive_disclosure.settled'])
    const input = seen[0]!
    assert.ok(input.mode === 'projection_differential')
    assert.deepEqual(
      input.disclosures.map(d => [d.value, d.lowControl]),
      [
        [950000, 'denied'],
        [12345, 'masked'],
      ],
    )
  })

  it('replays an omitted self-twin through the control-replay port', async () => {
    const replayed = arm({
      persona: VIEWER,
      operation: EXPOSURE,
      doc: { daten: [{ kontostand: 5 }] },
    })
    const calls: unknown[] = []
    const replay: DisclosureControlReplayer = {
      replay: (src, swaps) => (calls.push([src.exchangeId, swaps]), Promise.resolve(replayed)),
    }
    const source: RecordedProveExchange = { ...EXCHANGE, exchangeId: 'src-1' }
    const spec = projection({
      selfTwinRead: { kind: 'omitted', source, swaps: [['obj-1', 'own-1']] },
    })
    const { out } = await settle(spec, { replay })
    assert.ok(out.kind === 'settled' && out.input.mode === 'projection_differential')
    assert.equal(out.input.selfTwinExchangeId, replayed.exchangeId)
    assert.deepEqual(calls, [['src-1', [['obj-1', 'own-1']]]])
    const failing = await settle(spec, { replay: { replay: () => Promise.resolve(null) } })
    assert.ok(
      failing.out.kind === 'rejected' && failing.out.code === 'disclosure_control_replay_failed',
    )
  })

  const rejects: readonly [string, () => ProjectionDifferentialSpec, string][] = [
    [
      'public roster already in allowedProjections',
      () =>
        projection({
          allowedProjections: [
            arm({ persona: VIEWER, operation: '/mitglieder', doc: [{ k: 950000 }] }),
          ],
        }),
      'disclosure_allowed_projection',
    ],
    [
      'anonymous read already serves the value',
      () =>
        projection({
          anonymousReads: [arm({ persona: 'anon', operation: EXPOSURE, doc: { v: 12345 } })],
        }),
      'disclosure_anonymous_visible',
    ],
    [
      'own-tenant boolean flag { canEdit: true }',
      () => projection({ targets: [target(true), target(false)] }),
      'disclosure_trivial_leaf',
    ],
    [
      'null leaf',
      () => projection({ targets: [target(null), target(1)] }),
      'disclosure_trivial_leaf',
    ],
    [
      'constant value across objects',
      () => projection({ targets: [target(7), target(7)] }),
      'disclosure_constant_projection',
    ],
    [
      'a single object',
      () => projection({ targets: [target(950000)] }),
      'disclosure_constant_projection',
    ],
    [
      'self-twin serves the disclosed value (own data)',
      () =>
        projection({
          selfTwinRead: {
            kind: 'recorded',
            arm: arm({
              persona: VIEWER,
              operation: EXPOSURE,
              doc: { daten: [{ kontostand: 12345 }] },
            }),
          },
        }),
      'disclosure_self_twin_overlap',
    ],
    [
      'canonical read not denied',
      () => {
        const t = target(950000)
        const lowAfter = {
          ...t.lowAfter,
          status: 200,
          document: { kind: 'json', value: { konto: { kontostand: 950000 } } },
        } as const
        return projection({ targets: [{ ...t, lowAfter }, target(1)] })
      },
      'disclosure_low_control_not_denied',
    ],
    [
      'denial bound to a foreign media type (proxy page)',
      () => {
        const t = target(950000)
        return projection({
          targets: [{ ...t, lowBefore: { ...t.lowBefore, mediaType: 'text/html' } }, target(1)],
        })
      },
      'disclosure_low_control_not_denied',
    ],
    [
      'exposure serves a different value',
      () => {
        const t = target(950000)
        const b1 = {
          ...t.exposure[1],
          document: { kind: 'json', value: { daten: [{ kontostand: 1 }] } },
        } as const
        return projection({ targets: [{ ...t, exposure: [t.exposure[0], b1] }, target(2)] })
      },
      'disclosure_exposure_unserved',
    ],
    [
      'exposure not interleaved with the entitled reads',
      () => {
        const t = target(950000)
        return projection({
          targets: [{ ...t, exposure: [t.exposure[1], t.exposure[0]] }, target(2)],
        })
      },
      'disclosure_order_violated',
    ],
  ]
  for (const [name, spec, code] of rejects)
    it(`rejects: ${name}`, async () => {
      const { out, seen } = await settle(spec())
      assert.ok(out.kind === 'rejected', JSON.stringify(out))
      assert.equal(out.code, code)
      assert.equal(seen.length, 0)
    })

  it('rejects without an exclusive, foreign-quiet origin window', async () => {
    for (const quiesce of [
      { kind: 'unbound', reason: 'no barrier' },
      {
        kind: 'held',
        window: {
          state: 'open',
          holdsExclusive: true,
          foreignMutationsInWindow: 1,
          uncertainEpoch: false,
        },
      },
      {
        kind: 'held',
        window: {
          state: 'open',
          holdsExclusive: false,
          foreignMutationsInWindow: 0,
          uncertainEpoch: false,
        },
      },
    ] as const satisfies readonly OriginQuiesceProof[]) {
      const { out } = await settle(projection(), { quiesce })
      assert.ok(out.kind === 'rejected' && out.code === 'disclosure_origin_unquiesced')
    }
  })
})

// ---- causal_aggregate_disclosure ---------------------------------------------------------------------------------

const AGG = '/statistik/{id}'
function aggregate(
  values: readonly [number, number, number, number, number, number],
  over: Partial<CausalAggregateSpec> = {},
): CausalAggregateSpec {
  const read = (v: number) =>
    arm({
      persona: VIEWER,
      operation: AGG,
      segments: ['statistik', ORG],
      doc: { summe: { gehalt: v } },
    })
  const scopeTokenSource = arm({ persona: OWNER, operation: '/profil', doc: { organisation: ORG } })
  const collectionDenial = arm({
    persona: VIEWER,
    operation: '/gehaelter',
    query: [ORG],
    status: 403,
    doc: {},
  })
  const a0 = read(values[0])
  const a1 = read(values[1])
  const ctlWrite = arm({
    persona: VIEWER,
    method: 'POST',
    operation: '/gehaelter',
    status: 201,
    doc: {},
  })
  const aCtl = read(values[2])
  const w1 = arm({ persona: OWNER, method: 'POST', operation: '/gehaelter', status: 201, doc: {} })
  const a2a = read(values[3])
  const a2b = read(values[4])
  const w2 = arm({ persona: OWNER, method: 'POST', operation: '/gehaelter', status: 201, doc: {} })
  const a3 = read(values[5])
  return {
    mode: 'causal_aggregate_disclosure',
    viewer: VIEWER,
    owner: OWNER,
    aggregatePath: ['summe', 'gehalt'],
    scopeToken: ORG,
    scopeTokenSource,
    collectionDenial,
    baseline: [a0, a1],
    ownTenantWriteControl: { write: ctlWrite, after: aCtl },
    first: { write: w1, after: [a2a, a2b] },
    second: { write: w2, after: a3 },
    ...over,
  }
}

describe('causal_aggregate_disclosure', () => {
  it('settles two distinct owner deltas over quiescent baselines', async () => {
    const { out, counters } = await settle(
      aggregate([185000, 185000, 185000, 270000, 270000, 301000]),
    )
    assert.ok(
      out.kind === 'settled' && out.input.mode === 'causal_aggregate_disclosure',
      JSON.stringify(out),
    )
    assert.deepEqual(out.input.deltas, [85000, 31000])
    assert.deepEqual(counters, ['coding_prove.sensitive_disclosure.settled'])
  })

  const rejects: readonly [string, () => CausalAggregateSpec, string][] = [
    [
      "platform-wide aggregate moves on the viewer's own write",
      () => aggregate([10, 10, 11, 20, 20, 25]),
      'disclosure_global_aggregate',
    ],
    [
      'unstable baseline A0 !== A1',
      () => aggregate([10, 11, 11, 20, 20, 25]),
      'disclosure_baseline_unstable',
    ],
    [
      'mid-series drift A2a !== A2b',
      () => aggregate([10, 10, 10, 20, 21, 25]),
      'disclosure_series_unquiesced',
    ],
    ['equal deltas', () => aggregate([10, 10, 10, 20, 20, 30]), 'disclosure_intervention_inert'],
    [
      'inert intervention',
      () => aggregate([10, 10, 10, 10, 10, 30]),
      'disclosure_intervention_inert',
    ],
    [
      'collection served to the viewer',
      () => {
        const s = aggregate([10, 10, 10, 20, 20, 25])
        return { ...s, collectionDenial: { ...s.collectionDenial, status: 200 } }
      },
      'disclosure_collection_not_denied',
    ],
    [
      'scope token never observed on the owner wire',
      () => {
        const s = aggregate([10, 10, 10, 20, 20, 25])
        return {
          ...s,
          scopeTokenSource: {
            ...s.scopeTokenSource,
            document: { kind: 'json', value: { organisation: 'org-other' } },
          },
        }
      },
      'disclosure_scope_token_unobserved',
    ],
    [
      "owner in the viewer's tenant",
      () => {
        const s = aggregate([10, 10, 10, 20, 20, 25])
        return { ...s, first: { ...s.first, write: { ...s.first.write, tenant: 't-viewer' } } }
      },
      'disclosure_owner_not_foreign',
    ],
    [
      'boolean aggregate leaf',
      () => {
        const s = aggregate([10, 10, 10, 20, 20, 25])
        const a0 = {
          ...s.baseline[0],
          document: { kind: 'json', value: { summe: { gehalt: true } } },
        } as const
        return { ...s, baseline: [a0, s.baseline[1]] }
      },
      'disclosure_aggregate_unreadable',
    ],
  ]
  for (const [name, spec, code] of rejects)
    it(`rejects: ${name}`, async () => {
      const { out, seen } = await settle(spec())
      assert.ok(out.kind === 'rejected', JSON.stringify(out))
      assert.equal(out.code, code)
      assert.equal(seen.length, 0)
    })
})

describe('reject witness', () => {
  it('names the offending host exchanges, the origin window, or the spec shape', async () => {
    const spec = aggregate([10, 10, 11, 20, 20, 25])
    const { out } = await settle(spec)
    assert.ok(out.kind === 'rejected')
    assert.deepEqual(out.witness, {
      kind: 'exchanges',
      exchangeIds: [
        spec.ownTenantWriteControl.write.exchangeId,
        spec.ownTenantWriteControl.after.exchangeId,
      ],
    })
    const unbound = await settle(projection(), { quiesce: { kind: 'unbound', reason: 'none' } })
    assert.ok(unbound.out.kind === 'rejected' && unbound.out.witness.kind === 'origin_window')
  })
})

describe('disclosureArmOf', () => {
  it('builds a host-stamped arm and refuses unstamped hops', () => {
    assert.equal(disclosureArmOf(EXCHANGE, { sentOrder: null, doneOrder: 2 }), null)
    const a = disclosureArmOf(EXCHANGE, { sentOrder: 1, doneOrder: 2 })!
    assert.equal(a.mediaType, JSON_MT)
    assert.equal(a.method, 'GET')
    assert.deepEqual(a.pathSegments, ['konten', '42'])
    assert.deepEqual(a.queryValues, [ORG])
    const repeated = disclosureArmOf(
      { ...EXCHANGE, rawRequestUrl: `/k?o=a&o=${ORG}` },
      { sentOrder: 1, doneOrder: 2 },
    )!
    assert.deepEqual(repeated.queryValues, ['a', ORG])
    assert.deepEqual(a.document, { kind: 'json', value: { kontostand: 1 } })
  })
})

// ---- PGT-E2: authorized-read disclosure -> host producer -> live kernel.evaluateCausalProof ---------------------------

const CAUSAL_ORIGIN = 'https://app.example.test'
const HEX = '0123456789abcdef'
const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
const SECRET_MINT: HostDeltaMint = {
  kind: 'string',
  mintId: 'h-secret',
  alphabet: HEX,
  length: SECRET.length,
  value: SECRET,
}
const TENANT = 't-1'
const causalPersona = (
  id: string,
  role: string | null,
  tenant: string | null = TENANT,
): CodingProvePersonaInfo => ({
  id,
  tenant: id === 'anonymous' ? null : tenant,
  role,
  authenticated: id !== 'anonymous',
  routingHeaders: {},
})
/** `admin` outranks `viewer` (declared ladder + a live same-tenant denial witness); `owner` holds the victim data. */
const CAUSAL_PERSONAS = [
  causalPersona('viewer', 'member'),
  causalPersona('admin', 'admin'),
  causalPersona('owner', 'owner'),
  causalPersona('anonymous', null),
]
const ADMIN_OVER_VIEWER = {
  tenant: TENANT,
  origin: CAUSAL_ORIGIN,
  method: 'GET',
  pathAndQuery: '/api/settings',
  ownerExchange: { persona: 'admin' },
  memberExchange: { persona: 'viewer', status: 403 },
}
/** C101 M2: the owner (the projection's privileged reader) outranks the viewer: the projection custody arms. */
const OWNER_OVER_VIEWER = { ...ADMIN_OVER_VIEWER, ownerExchange: { persona: 'owner' } }

interface CausalStep {
  readonly id: string
  readonly who: string
  readonly method?: string
  readonly path: string
  readonly status: number
  readonly body?: string
  readonly response: unknown
}
function recorded(s: CausalStep, seq: number): RecordedProveExchange {
  const headers: Record<string, string> = {
    accept: 'application/json',
    origin: CAUSAL_ORIGIN,
    ...(s.body === undefined ? {} : { 'content-type': 'application/json' }),
    ...(s.who === 'anonymous' ? {} : { cookie: `sid=${s.who}` }),
  }
  return {
    exchangeId: s.id,
    seq,
    origin: CAUSAL_ORIGIN,
    method: s.method ?? 'GET',
    path: s.path,
    pathAndQuery: s.path,
    query: {},
    rawRequestUrl: `${CAUSAL_ORIGIN}${s.path}`,
    rawRequestHeaders: headers,
    rawRequestBody: s.body,
    requestHeaders: headers,
    requestBody: s.body,
    requestJson: s.body === undefined ? undefined : JSON.parse(s.body),
    status: s.status,
    responseHeaders: { 'content-type': 'application/json' },
    responseBody: JSON.stringify(s.response),
    responseJson: s.response,
    actorPersona: s.who,
    actorTenant: s.who === 'anonymous' ? null : TENANT,
    actorRole: null,
    credentialFingerprint: s.who === 'anonymous' ? null : `fp-${s.who}`,
    usedHandles: [],
  }
}

function causalRound(
  steps: readonly CausalStep[],
  witnesses: readonly unknown[] = [ADMIN_OVER_VIEWER, OWNER_OVER_VIEWER],
) {
  const counters: string[] = []
  const taps: CausalProofRequest[] = []
  const core = {
    personaMap: new Map(CAUSAL_PERSONAS.map(p => [p.id, p])),
    evidence: { kind: 'unbound' },
    roleWitnesses: { kind: 'bound', witnesses: () => witnesses, dispatchOrderOf: () => null },
    kernel: createKernel(),
    kernelSnapshots: {
      kind: 'bound',
      onCausalProofEvaluated: (r: CausalProofRequest) => taps.push(r),
      onScenarioOracleEvaluated: () => undefined,
    },
    onCounter: (name: string) => counters.push(name),
  } as unknown as ProveHostCore
  const state = {
    exchanges: steps.map((s, i) => recorded(s, i + 1)),
    ...newRoundExecLedgers(),
  } as unknown as RoundState
  state.deltaMints.set(SECRET_MINT.mintId, SECRET_MINT)
  return { core, state, counters, taps }
}

const PREVIEW = '/api/notes/n-1/preview'
const secretSteps = (
  over: { peer?: number; anon?: { status: number; response: unknown } } = {},
): CausalStep[] => [
  { id: 'low', who: 'viewer', path: PREVIEW, status: 200, response: { id: 'n-1', title: 't' } },
  {
    id: 'plant',
    who: 'owner',
    method: 'PATCH',
    path: '/api/notes/n-1',
    status: 200,
    body: JSON.stringify({ memo: SECRET }),
    response: { ok: true },
  },
  {
    id: 'peer',
    who: 'admin',
    path: PREVIEW,
    status: over.peer ?? 403,
    response: over.peer === 200 ? { id: 'n-1', title: 't' } : { error: 'denied' },
  },
  {
    id: 'exposure',
    who: 'viewer',
    path: PREVIEW,
    status: 200,
    response: { id: 'n-1', title: 't', memo: SECRET },
  },
  {
    id: 'anon',
    who: 'anonymous',
    path: PREVIEW,
    ...(over.anon ?? { status: 401, response: { error: 'login' } }),
  },
]
const SECRET_SPEC: SensitiveDisclosureCausalSpec = {
  mode: 'secret_mint',
  plant: 'plant',
  lowBefore: 'low',
  exposure: 'exposure',
  fieldPath: ['memo'],
  withheldPair: { kind: 'untagged' },
}

const LEAKS = ['ZK-7731', 'QM-2049'] as const
const projectionSteps = (over: { peer?: number; anonLeak?: boolean } = {}): CausalStep[] => {
  const note = (i: number) => `/api/notes/n-${i + 1}`
  const reads = LEAKS.flatMap((v, i): CausalStep[] => [
    {
      id: `priv-${i}`,
      who: 'owner',
      path: note(i),
      status: 200,
      response: { id: `n-${i + 1}`, name: `emp-${i + 1}`, salary: v },
    },
    {
      id: `low-${i}`,
      who: 'viewer',
      path: note(i),
      status: 200,
      response: { id: `n-${i + 1}`, name: `emp-${i + 1}` },
    },
  ])
  const exposures = LEAKS.map((v, i): CausalStep => ({
    id: `exp-${i}`,
    who: 'viewer',
    path: `${note(i)}/card`,
    status: 200,
    response: { id: `n-${i + 1}`, salary: v },
  }))
  const anons = LEAKS.map((v, i): CausalStep =>
    over.anonLeak === true && i === 1
      ? {
          id: `anon-${i}`,
          who: 'anonymous',
          path: `${note(i)}/card`,
          status: 200,
          response: { id: `n-${i + 1}`, salary: v },
        }
      : {
          id: `anon-${i}`,
          who: 'anonymous',
          path: `${note(i)}/card`,
          status: 401,
          response: { error: 'login' },
        },
  )
  const peerStatus = over.peer ?? 403
  const peer: CausalStep = {
    id: 'peer',
    who: 'admin',
    path: `${note(0)}/card`,
    status: peerStatus,
    response: peerStatus === 200 ? { id: 'n-1', salary: LEAKS[0] } : { error: 'denied' },
  }
  return [...reads, peer, ...exposures, ...anons]
}
const PROJECTION_SPEC: SensitiveDisclosureCausalSpec = {
  mode: 'projection_differential',
  privilegedSite: { entityPath: ['id'], fieldPath: ['salary'] },
  exposureSite: { entityPath: ['id'], fieldPath: ['salary'] },
  targets: [
    { privileged: 'priv-0', lowBefore: 'low-0', exposure: 'exp-0' },
    { privileged: 'priv-1', lowBefore: 'low-1', exposure: 'exp-1' },
  ],
}

async function evaluated(steps: readonly CausalStep[], spec: SensitiveDisclosureCausalSpec) {
  const round = causalRound(steps)
  const out = await settleSensitiveDisclosureCausal(round.core, round.state, spec)
  assert.equal(out.kind, 'evaluated', JSON.stringify(out))
  assert.ok(out.kind === 'evaluated')
  return { ...round, out }
}

describe('settleSensitiveDisclosureCausal: host producer -> live kernel.evaluateCausalProof', async () => {
  it("C108 (e916bbb05c89): an outranking admin denied the viewer's own read never arms a read disclosure", async () => {
    // Clean twin: the admin's 403 on the viewer's preview shows only that the preview is per-user scope. An outranked
    // peer's denial needs the actor's own refused READ of the object a served WRITE probe addresses, which a read
    // disclosure never has, so the producer arms no peer custody (and the kernel would reject one).
    const round = causalRound(secretSteps(), [ADMIN_OVER_VIEWER])
    assert.deepEqual(await settleSensitiveDisclosureCausal(round.core, round.state, SECRET_SPEC), {
      kind: 'unarmed',
      reason: { kind: 'outranked_peer_denial_missing' },
    })
    assert.deepEqual(round.taps, [])
  })

  it('confirms a projection_differential disclosure on two entities (KIS tapped)', async () => {
    const { out, taps, counters } = await evaluated(projectionSteps(), PROJECTION_SPEC)
    assert.equal(out.result.ok, true, JSON.stringify(out.result))
    assert.deepEqual(out.request.boundary, {
      dimension: 'intra_tenant_role',
      probe: 'exp-0',
      control: {
        kind: 'same_request_withheld',
        served: 'priv-0',
        withheld: 'low-0',
        tenancy: 'same_tenant',
      },
      entitlement: {
        kind: 'role_withheld_projection',
        victim: 'priv-0',
        victimTenancy: 'same_tenant',
        victimRole: 'outranks_actor',
      },
    })
    assert.deepEqual(taps, [out.request])
    assert.ok(counters.includes('coding_prove.sensitive_disclosure.causal_confirmed'))
    assert.ok(out.request.disclosure.kind === 'projection_differential')
    assert.deepEqual(
      out.request.disclosure.targets.map(t => t.anonControl),
      ['anon-0', 'anon-1'],
    )
    assert.deepEqual(out.request.disclosure.privilegedSite.fieldPath, [
      { kind: 'key', key: 'salary' },
    ])
  })

  it('clean twin: an anonymous read serving the same leaf rejects (public data, never a disclosure)', async () => {
    const projected = await evaluated(projectionSteps({ anonLeak: true }), PROJECTION_SPEC)
    assert.equal(projected.out.result.ok, false)
    assert.ok(
      !projected.out.result.ok && projected.out.result.rejectCode === 'causal_effect_unwitnessed',
    )
  })

  it('clean twin: a viewer canonical read that serves the leaf rejects at the boundary', async () => {
    const served = projectionSteps().map(s =>
      s.id === 'low-0' ? { ...s, response: { id: 'n-1', name: 'emp-1', salary: LEAKS[0] } } : s,
    )
    for (const { steps, spec } of [{ steps: served, spec: PROJECTION_SPEC }]) {
      const { out, counters } = await evaluated(steps, spec)
      assert.equal(out.result.ok, false, JSON.stringify(out.result))
      assert.ok(!out.result.ok && out.result.rejectCode === 'causal_boundary_uncontrolled')
      assert.ok(
        counters.includes(
          'coding_prove.sensitive_disclosure.causal_rejected.causal_boundary_uncontrolled',
        ),
      )
    }
  })

  it('is unarmed without a host-ordered outranking peer, an anon control, or a planted host mint', async () => {
    const noOrder = causalRound(secretSteps(), [])
    assert.deepEqual(
      await settleSensitiveDisclosureCausal(noOrder.core, noOrder.state, SECRET_SPEC),
      {
        kind: 'unarmed',
        reason: { kind: 'outranked_peer_denial_missing' },
      },
    )
    const noAnon = causalRound(secretSteps().filter(s => s.id !== 'anon'))
    assert.deepEqual(
      await settleSensitiveDisclosureCausal(noAnon.core, noAnon.state, SECRET_SPEC),
      {
        kind: 'unarmed',
        reason: { kind: 'anon_control_missing', exposure: 'exposure' },
      },
    )
    const unplanted = causalRound(secretSteps())
    unplanted.state.deltaMints.clear()
    assert.deepEqual(
      await settleSensitiveDisclosureCausal(unplanted.core, unplanted.state, SECRET_SPEC),
      {
        kind: 'unarmed',
        reason: { kind: 'secret_mint_unbound' },
      },
    )
    const stray = causalRound(secretSteps())
    assert.deepEqual(
      await settleSensitiveDisclosureCausal(stray.core, stray.state, {
        ...SECRET_SPEC,
        plant: 'nope',
      }),
      { kind: 'unarmed', reason: { kind: 'arm_unrecorded', exchangeId: 'nope' } },
    )
    assert.deepEqual(stray.taps, [])
  })
})

describe('sensitive_disclosure prove route: role-tagged arms + bound paths -> causal kernel', () => {
  const tagged = (
    steps: readonly CausalStep[],
    roles: Readonly<Record<string, string>>,
    witnesses?: readonly unknown[],
  ) => {
    const round = causalRound(steps, witnesses)
    const exchanges = round.state.exchanges.map(e =>
      roles[e.exchangeId] ? { ...e, roleTag: roles[e.exchangeId] } : e,
    )
    Object.assign(round.state, {
      exchanges,
      bindings: { explicit: true, adopted: [], cliArgs: {}, params: new Map() },
    })
    return round
  }
  const SECRET_ROLES = {
    low: 'lowBefore',
    plant: 'plant',
    peer: 'peerControl',
    exposure: 'exposure',
  }
  const settle = (round: ReturnType<typeof tagged>, mode?: string) =>
    settleSensitiveDisclosureRound(round.core, round.state, {
      oracle: SENSITIVE_DISCLOSURE_ORACLE,
      script: '',
      ...(mode === undefined ? {} : { mode }),
    })

  it('routes through the field-level authz settlement kind by canonical name', () => {
    assert.equal(resolveOracleRoute(SENSITIVE_DISCLOSURE_ORACLE)?.settlement, 'field_scope_rls')
    assert.equal(
      resolveOracleRoute(SENSITIVE_DISCLOSURE_ORACLE)?.kernelVulnClass,
      'info_disclosure',
    )
  })

  it('C108 (e916bbb05c89): a secret_mint read whose only role custody is an admin denial never confirms', async () => {
    // Clean twin of the former outranked-peer TP: the admin's 403 on the viewer's own preview is per-user scope.
    const round = tagged(secretSteps(), SECRET_ROLES, [ADMIN_OVER_VIEWER])
    round.state.bindings.params.set('fieldPath', '/memo')
    const out = await settle(round)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.ok(!out.confirmed && out.reasonCode === 'causal_disclosure_unarmed')
    assert.equal(out.failedStage, 'causal_disclosure_unarmed.outranked_peer_denial_missing')
    assert.equal(round.taps.length, 0)
  })

  it('TP projection_differential: the i-th privileged / lowBefore / exposure arms form target i', async () => {
    const roles: Record<string, string> = { peer: 'peerControl' }
    for (const i of [0, 1])
      Object.assign(roles, {
        [`priv-${i}`]: 'privileged',
        [`low-${i}`]: 'lowBefore',
        [`exp-${i}`]: 'exposure',
      })
    const round = tagged(projectionSteps(), roles)
    for (const k of ['privilegedEntityPath', 'exposureEntityPath'])
      round.state.bindings.params.set(k, '/id')
    for (const k of ['privilegedFieldPath', 'exposureFieldPath'])
      round.state.bindings.params.set(k, '/salary')
    const out = await settle(round, 'projection_differential')
    assert.equal(out.confirmed, true, JSON.stringify(out))
  })

  it('clean twin (0 FP): a served outranking peer or a public anon read rejects with the causal code', async () => {
    for (const steps of [
      secretSteps({ peer: 200 }),
      secretSteps({ anon: { status: 200, response: { id: 'n-1', memo: SECRET } } }),
    ]) {
      const round = tagged(steps, SECRET_ROLES)
      round.state.bindings.params.set('fieldPath', '/memo')
      const out = await settle(round)
      assert.equal(out.confirmed, false)
      assert.ok(!out.confirmed && out.reasonCode.startsWith('causal_'), JSON.stringify(out))
    }
  })

  it('fails closed on a missing path, a missing role, an unknown mode, or an unarmed citation', async () => {
    const noPath = await settle(tagged(secretSteps(), SECRET_ROLES))
    assert.ok(!noPath.confirmed && noPath.reasonCode === 'missing_disclosure_claim')
    const noRole = tagged(secretSteps(), { low: 'lowBefore', exposure: 'exposure' })
    noRole.state.bindings.params.set('fieldPath', '/memo')
    const missing = await settle(noRole)
    assert.ok(!missing.confirmed && missing.reasonCode === 'missing_witness_role')
    const badMode = await settle(tagged(secretSteps(), SECRET_ROLES), 'aggregate')
    assert.ok(!badMode.confirmed && badMode.reasonCode === 'missing_disclosure_claim')
    const unplanted = tagged(secretSteps(), SECRET_ROLES)
    unplanted.state.bindings.params.set('fieldPath', '/memo')
    unplanted.state.deltaMints.clear()
    const unarmed = await settle(unplanted)
    assert.ok(!unarmed.confirmed && unarmed.reasonCode === 'causal_disclosure_unarmed')
    assert.equal(unarmed.failedStage, 'causal_disclosure_unarmed.secret_mint_unbound')
    assert.deepEqual(unplanted.taps, [])
  })
})
