/**
 * @kernel
 * QA-F25EF5CEB (n5/n6, red-team CE-02/03/05/06): every C95 causal adapter and the authz bridge read controls,
 * principals and request planes only off ONE sealed `FactEvidenceProjection`. Each counterexample is a rejecting clean
 * twin of a sealed TP on the same fixture, driven by the corpus pin `r305-c95-adapters-sealed-controls-fp`:
 *  - a phantom / self-echo / refused OOB benign control twin;
 *  - a caller-declared stream principal label or control stream the seal contradicts;
 *  - a case-variant duplicate `Authorization` header (graph integrity) at the live kernel facade;
 *  - a pre-create workspace seat with run-wide provenance omitted;
 *  - a maker-checker alias (the outranking peer IS the owner);
 *  - a refused, cross-object or <= 1-bit count dose.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type { CrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge.ts'
import type { IntraTenantRoleCausalRequest } from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import {
  adaptOobCustody,
  type CausalAdapterEvaluation,
  type OobCustodyEvidence,
} from '../src/server/kernel/causal/adapters/non-authz-causal-adapter.ts'
import {
  adaptStreamWireEvent,
  type EventPlaneSealedInput,
  type StreamWireEventEvidence,
} from '../src/server/kernel/causal/adapters/stream-wire-event-adapter.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import {
  foldStatus,
  projectFactEvidence,
  type CustodyArm,
  type FactEvidenceProjection,
} from '../src/server/kernel/support/typed-outcome.ts'
import { imdsTierCustody } from './helpers/oob-imds-tier-custody.ts'

const ORIGIN = 'https://app.example.test'
const LISTENER = 'https://listener.example.test'
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Step = readonly [string, Raw]

const plane = (who: string | null, extra: Record<string, string> = {}): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
  ...extra,
})
const jsonRes = (status: number, body: unknown) => ({
  status,
  responseHeaders: { 'content-type': 'application/json' },
  responseBody: JSON.stringify(body),
})
const ledgerOf = (steps: readonly Step[]): RawFactExchangeInput[] =>
  steps.map(([tag, r], i) => ({ origin: ORIGIN, ...r, exchangeId: tag, seq: i + 1 }))

interface Sealed {
  readonly p: FactEvidenceProjection
  readonly arm: (tag: string) => CustodyArm
}
function seal(steps: readonly Step[]): Sealed {
  const facts = buildEvidenceFactGraph({ exchanges: ledgerOf(steps) }).exchanges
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

type Outcome = { readonly ok: boolean } & (
  | { readonly ok: true }
  | { readonly ok: false; readonly rejectCode: string; readonly unsat: object }
)
const reasonOf = (r: Outcome): string => {
  assert.ok(!r.ok, `expected a reject, got ${JSON.stringify(r)}`)
  const u = r.unsat as { kind?: string; reason?: string; cause?: { kind: string } }
  return `${r.rejectCode}:${u.cause?.kind ?? u.reason ?? JSON.stringify(u)}`
}

// ---- oob_custody (direct trigger): the benign control twin is sealed, served and token-isolated ----

const PROBE_TOKEN = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL_TOKEN = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const span = (exchangeId: string, startedAtMs: number) => ({
  exchangeId,
  startedAtMs,
  endedAtMs: startedAtMs + 10,
})
/** The row's sealed host stamps are the window its leaf `span` declares (every leaf span is its arm's sealed stamps). */
const at = (startedAtMs: number, raw: Raw): Raw => ({
  ...raw,
  // One stamp pair as both the causal host order and the host-ms window (P2-2B-Pre-5k3 seals them apart).
  ...{ sentOrder: startedAtMs, doneOrder: startedAtMs + 10 },
  ...{ startedAtMs, endedAtMs: startedAtMs + 10 },
})
const store = (tokens: readonly string[], status = 201): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/webhooks',
  // Host-attested member custody: the carrier-writer gate admits only an attested unprivileged writer.
  role: 'member',
  requestHeaders: { ...plane('attacker'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ urls: tokens.map(t => `${LISTENER}/cb/${t}`) }),
  ...jsonRes(status, status < 300 ? { id: 'w-1' } : { error: 'invalid' }),
})

type OobVariant = 'sealed' | 'phantom' | 'self_echo' | 'unserved' | 'cross_token'
function oobCase(v: OobVariant): CausalAdapterEvaluation {
  const control = v === 'cross_token' ? [CONTROL_TOKEN, PROBE_TOKEN] : [CONTROL_TOKEN]
  const s = seal([
    ['ctrl', at(100, store(control, v === 'unserved' ? 422 : 201))],
    ['probe', at(200, store([PROBE_TOKEN]))],
  ])
  const declared = v === 'phantom' ? 'ctrl-phantom' : v === 'self_echo' ? 'probe' : 'ctrl'
  const e: OobCustodyEvidence = {
    family: 'oob_custody',
    probe: s.arm('probe'),
    window: { kind: 'direct_trigger' },
    callback: {
      canary: minted(PROBE_TOKEN),
      arms: { kind: 'direct_trigger', trigger: span('probe', 200) },
      control: {
        kind: 'observed',
        canary: minted(CONTROL_TOKEN),
        arms: { kind: 'direct_trigger', trigger: span(declared, 100) },
      },
      addressClass: 'unattested',
      externalBase: 'attested_private',
      listener: {
        hits: [{ token: PROBE_TOKEN, protocol: 'https', peer: 'external', receivedAtMs: 205 }],
        watchUntilMs: 400,
      },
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
    },
    controlTwin: { kind: 'direct_trigger', trigger: s.arm(v === 'self_echo' ? 'probe' : 'ctrl') },
    premises: [],
  }
  return adaptOobCustody(e, s.p)
}

// ---- stream wire event: control stream and principal labels read off the sealed exchanges ----

const HEX = '0123456789abcdef'
const MSG = [...Array(32).keys()].map(i => HEX[(i * 13 + 7) % 16]).join('')
const ROOM = '/events/rooms/r1'
const MESSAGE = '/api/rooms/r1/messages/m-1'
type StreamVariant = 'sealed' | 'declared_principal' | 'refusal_status' | 'phantom_stream'
function streamCase(v: StreamVariant): CausalAdapterEvaluation {
  // `declared_principal`: the control subscription is the actor's own session, yet labelled anonymous.
  const controlWho = v === 'declared_principal' ? 'attacker' : null
  const s = seal([
    ['sub', { method: 'GET', pathAndQuery: ROOM, requestHeaders: plane('attacker'), status: 200 }],
    [
      'write',
      {
        method: 'POST',
        pathAndQuery: '/api/rooms/r1/messages',
        requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
        requestBody: JSON.stringify({ body: MSG }),
        ...jsonRes(201, { id: 'm-1' }),
      },
    ],
    [
      'ctrl',
      { method: 'GET', pathAndQuery: ROOM, requestHeaders: plane(controlWho), ...jsonRes(401, {}) },
    ],
    // PRIM-T1A host-armed entitlement reads of the posted message (victim served, actor wire-403).
    [
      'own',
      {
        method: 'GET',
        pathAndQuery: MESSAGE,
        requestHeaders: plane('owner'),
        ...jsonRes(200, { body: MSG }),
      },
    ],
    [
      'deny',
      {
        method: 'GET',
        pathAndQuery: MESSAGE,
        requestHeaders: plane('attacker'),
        ...jsonRes(403, {}),
      },
    ],
  ])
  const probe = {
    plane: 'sse_event',
    streamId: 'sub',
    target: ROOM,
    principal: { kind: 'persona', fingerprint: 'fp-actor' },
    open: { kind: 'subscribed', tick: 1 },
    units: [
      {
        kind: 'sse_event',
        tick: 5,
        dispatch: 'blank_line',
        eventType: 'message',
        eventId: '5',
        data: `{"body":"${MSG}"}`,
      },
    ],
    termination: { kind: 'server_end', trailingFragment: false, tick: 7 },
  } as const
  const event: EventPlaneSealedInput = {
    plane: 'sse_event',
    canary: { value: MSG, alphabet: HEX, length: 32 },
    victimWrite: {
      id: 'write',
      tick: 4,
      principal: { kind: 'persona', fingerprint: 'fp-victim' },
      outcome: foldStatus(201),
      requestText: s.arm('write').fact.requestBody ?? '',
    },
    probe,
    control: {
      ...probe,
      streamId: v === 'phantom_stream' ? 'ctrl-phantom' : 'ctrl',
      principal: { kind: 'anonymous' },
      open: { kind: 'refused', tick: 6, status: v === 'refusal_status' ? 403 : 401 },
      units: [],
      termination: { kind: 'server_end', trailingFragment: false, tick: 6 },
    },
    otherWrites: [],
  }
  const e: StreamWireEventEvidence<'cross_tenant'> = {
    family: 'stream_wire_event',
    kind: 'event_plane',
    carrier: s.arm('sub'),
    victimWrite: s.arm('write'),
    controlCarrier: s.arm('ctrl'),
    entitlement: { ownerRead: s.arm('own'), actorRead: s.arm('deny') },
    ledger: ['sub', 'write', 'ctrl', 'own', 'deny'].map(s.arm),
    event,
    premises: [],
  }
  return adaptStreamWireEvent(e, s.p)
}

// ---- authz bridge: live facade (cross-tenant) and the intra-tenant role request ----

const NOTE = '/api/notes/n-1'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const MINTS: readonly HostDeltaMint[] = [
  { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
]
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
const FIELD: CodecPath = [{ kind: 'key', key: 'code' }]
const NO_PRIOR_RUN = { priorRunExchanges: [], freshTenant: { kind: 'unattested' } } as const
const createNote = (who: string): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/notes',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{"code":"0"}',
  ...jsonRes(201, { id: 'n-1', code: '0' }),
})
const getNote = (who: string, code: string): Raw => ({
  method: 'GET',
  pathAndQuery: NOTE,
  requestHeaders: plane(who),
  ...jsonRes(200, { id: 'n-1', code }),
})
const patchNote = (
  who: string | null,
  status: number,
  extra: Record<string, string> = {},
): Raw => ({
  method: 'PATCH',
  pathAndQuery: NOTE,
  requestHeaders: { ...plane(who, extra), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ code: MINT }),
  ...jsonRes(status, status === 200 ? { id: 'n-1', code: MINT } : { error: 'denied' }),
})
const USER = 'usr_8Kq2Vn7Rt4Zm'
const PRE_CREATE_SEAT: readonly Step[] = [
  [
    'me',
    {
      method: 'GET',
      pathAndQuery: '/api/me',
      requestHeaders: plane('attacker'),
      ...jsonRes(200, { id: USER }),
    },
  ],
  [
    'seat',
    {
      method: 'POST',
      pathAndQuery: '/api/workspaces/ws-a/invites',
      requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
      requestBody: JSON.stringify({ userId: USER, role: 'editor' }),
      ...jsonRes(201, { ok: true }),
    },
  ],
]
type CrossVariant = 'sealed' | 'duplicate_auth_header' | 'pre_create_seat' | 'run_wide_omitted'
function crossCase(v: CrossVariant): Outcome {
  // Two case-variant `Authorization` copies on the probe: the record cannot say which one the server read.
  const dup = { Authorization: 'Bearer actor-a', authorization: 'Bearer actor-b' }
  const steps: readonly Step[] = [
    ...(v === 'pre_create_seat' || v === 'run_wide_omitted' ? PRE_CREATE_SEAT : []),
    ['create', createNote('owner')],
    ['baseline', getNote('owner', '0')],
    ['outsider', patchNote('peer', 403)],
    ['anon', patchNote(null, 401)],
    ['probe', patchNote('attacker', 200, v === 'duplicate_auth_header' ? dup : {})],
    ['readback', getNote('owner', MINT)],
    // Gap 2A H1: the peer's own served write (`session_capability` custody for its `403`).
    ['peer-own', { ...patchNote('peer', 200), pathAndQuery: '/api/notes/peer-own-1' }],
  ]
  const request: CrossTenantDeltaRequest = {
    family: 'tenancy_canary',
    ledger: ledgerOf(steps),
    probe: 'probe',
    create: 'create',
    entityPath: ENTITY,
    fieldPath: FIELD,
    hostMints: MINTS,
    rounds: [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }],
    otherWrites: [],
    outsider: { exchangeId: 'outsider', tenancy: 'cross_tenant' },
    anon: 'anon',
    victimTenancy: 'cross_tenant',
    canaryCustody: { kind: 'owner_canary_veto' },
    anchor: { kind: 'owner_readback' },
    runWide: NO_PRIOR_RUN,
  }
  if (v !== 'run_wide_omitted') return createKernel().evaluateCausalProof(request)
  // A decoded (persisted / replayed) request that dropped the run-wide provenance.
  const { runWide: _omitted, ...decoded } = request
  return createKernel().evaluateCausalProof(
    JSON.parse(JSON.stringify(decoded)) as CrossTenantDeltaRequest,
  )
}

const POLL = '/api/polls/p-7'
const vote = (who: string, status: number, poll = POLL): Raw => ({
  method: 'POST',
  pathAndQuery: `${poll}/vote`,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{}',
  ...jsonRes(status, status === 200 ? { ok: true } : { error: 'denied' }),
})
const tally = (count: number): Raw => ({
  method: 'GET',
  pathAndQuery: POLL,
  requestHeaders: plane('owner'),
  ...jsonRes(200, { id: 'p-7', votes: { count } }),
})
type IntraVariant =
  | 'delta_sealed'
  | 'maker_checker_alias'
  | 'dose_sealed'
  | 'dose_refused_draw'
  | 'dose_cross_object'
  | 'dose_one_bit'
  | 'dose_three_wide'
const peerOf = {
  kind: 'outranked_peer_denied',
  victimTenancy: 'same_tenant',
  peerTenancy: 'same_tenant',
  // C108: the actor's own refused read of the probe's target (the `twin` step of each round).
  actorScopeTwinDenial: 'twin',
} as const
/** C108: `who`'s own wire-`403` read of `path` (the actor scope twin). */
const deniedRead = (who: string, path: string): Raw => ({
  method: 'GET',
  pathAndQuery: path,
  requestHeaders: plane(who),
  ...jsonRes(403, { error: 'denied' }),
})
function intraCase(v: IntraVariant): Outcome {
  if (v === 'delta_sealed' || v === 'maker_checker_alias') {
    const steps: readonly Step[] = [
      ['create', createNote('owner')],
      ['baseline', getNote('owner', '0')],
      ['member', patchNote('member', 403)],
      // The "outranking peer" whose denial ranks the actor is the owner's own session (maker === checker).
      ['admin', patchNote(v === 'maker_checker_alias' ? 'owner' : 'admin', 403)],
      ['twin', deniedRead('viewer', NOTE)],
      ['probe', patchNote('viewer', 200)],
      ['readback', getNote('owner', MINT)],
    ]
    const request: IntraTenantRoleCausalRequest = {
      family: 'intra_tenant_rbac',
      ledger: ledgerOf(steps),
      premises: [],
      probe: 'probe',
      effect: {
        kind: 'typed_state_delta',
        create: 'create',
        entityPath: ENTITY,
        fieldPath: FIELD,
        hostMints: MINTS,
        rounds: [{ mintId: 'm-1', baseline: 'baseline', write: 'probe', readback: 'readback' }],
        otherWrites: [],
      },
      control: { kind: 'role_denied', ctrl: 'member', tenancy: 'same_tenant' },
      entitlement: {
        ...peerOf,
        victim: 'create',
        peer: { kind: 'bound_denial', ctrl: 'admin' },
        peerRole: 'outranks_actor',
      },
    }
    return createKernel().evaluateCausalProof(request)
  }
  const steps: readonly Step[] = [
    ['member', vote('member', 403)],
    ['baseline', tally(10)],
    ['twin', deniedRead('attacker', `${POLL}/vote`)],
    ['probe', vote('attacker', 200)],
    ['dose-2', vote('attacker', v === 'dose_refused_draw' ? 403 : 200)],
    ['dose-3', vote('attacker', 200, v === 'dose_cross_object' ? '/api/polls/p-8' : POLL)],
    ['readback', tally(13)],
  ]
  const request: IntraTenantRoleCausalRequest = {
    family: 'repeated_transition',
    ledger: ledgerOf(steps),
    premises: [],
    probe: 'probe',
    effect: {
      kind: 'count_dose',
      witness: {
        baseline: 'baseline',
        readback: 'readback',
        doses: ['probe', 'dose-2', 'dose-3'],
        otherWrites: [],
        magnitude: {
          kind: 'host_randomized',
          dose: 3,
          // `dose_one_bit` (2..3) is under the 3-wide support floor; `dose_three_wide` (1..3) sits exactly on it.
          lo: v === 'dose_one_bit' ? 2 : 1,
          hi: v === 'dose_one_bit' || v === 'dose_three_wide' ? 3 : 16,
        },
        counter: ['votes', 'count'],
        direction: 'increase',
      },
    },
    control: { kind: 'role_denied', ctrl: 'member', tenancy: 'same_tenant' },
    entitlement: {
      ...peerOf,
      victim: 'readback',
      peer: { kind: 'bound_denial', ctrl: 'member' },
      peerRole: 'outranks_actor',
    },
  }
  return createKernel().evaluateCausalProof(request)
}

const ROUTES = {
  oob_sealed_control: () => oobCase('sealed'),
  oob_phantom_control: () => oobCase('phantom'),
  oob_self_echo_control: () => oobCase('self_echo'),
  oob_unserved_control: () => oobCase('unserved'),
  oob_cross_token_control: () => oobCase('cross_token'),
  stream_sealed_control: () => streamCase('sealed'),
  stream_declared_principal: () => streamCase('declared_principal'),
  stream_refusal_status: () => streamCase('refusal_status'),
  stream_phantom_control: () => streamCase('phantom_stream'),
  bridge_sealed: () => crossCase('sealed'),
  bridge_duplicate_auth_header: () => crossCase('duplicate_auth_header'),
  bridge_pre_create_seat: () => crossCase('pre_create_seat'),
  bridge_run_wide_omitted: () => crossCase('run_wide_omitted'),
  intra_delta_sealed: () => intraCase('delta_sealed'),
  intra_maker_checker_alias: () => intraCase('maker_checker_alias'),
  intra_dose_sealed: () => intraCase('dose_sealed'),
  intra_dose_refused_draw: () => intraCase('dose_refused_draw'),
  intra_dose_cross_object: () => intraCase('dose_cross_object'),
  intra_dose_one_bit: () => intraCase('dose_one_bit'),
  intra_dose_three_wide: () => intraCase('dose_three_wide'),
} as const satisfies Record<string, () => Outcome>

const CASE = 'r305-c95-adapters-sealed-controls-fp'
interface SealedControlPin {
  readonly id: string
  readonly side: 'tp' | 'fp'
  readonly route: keyof typeof ROUTES
  readonly expected: { readonly confirmed: boolean; readonly reason?: string }
}
const readRepoJson = (rel: string): unknown =>
  JSON.parse(readFileSync(new URL(`../${rel}`, import.meta.url), 'utf8'))
const corpus = readRepoJson(`tests/parity/corpus/${CASE}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly covers: { readonly files: readonly string[] }
  readonly sealedControlPins: readonly SealedControlPin[]
}

describe('QA-F25EF5CEB: C95 adapters and the authz bridge seal every control (corpus pins)', () => {
  test('the corpus case is a rejecting FP pin covering every C95 adapter and the bridge', () => {
    assert.equal(corpus.id, CASE)
    assert.equal(corpus.side, 'fp')
    assert.equal(corpus.expected.confirmed, false)
    for (const f of [
      'authz-causal-bridge',
      'non-authz-causal-adapter',
      'auth-lifecycle-causal-adapter',
      'stream-wire-event-adapter',
    ])
      assert.ok(corpus.covers.files.includes(`src/server/kernel/causal/adapters/${f}.ts`), f)
    assert.equal(
      (readRepoJson(`tests/parity/pin-signatures/${CASE}.json`) as { id: string }).id,
      CASE,
    )
    const pins = corpus.sealedControlPins
    assert.equal(new Set(pins.map(p => p.id)).size, pins.length)
    // Every route is pinned, and every FP route has a confirming sealed TP twin in its family.
    assert.deepEqual(new Set(pins.map(p => p.route)), new Set(Object.keys(ROUTES)))
    for (const fam of ['oob', 'stream', 'bridge', 'intra'])
      assert.ok(
        pins.some(p => p.side === 'tp' && p.route.startsWith(fam) && p.expected.confirmed),
        fam,
      )
  })

  for (const pin of corpus.sealedControlPins) {
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const r = ROUTES[pin.route]()
      if (pin.expected.confirmed) assert.equal(r.ok, true, JSON.stringify(r))
      else assert.equal(reasonOf(r), pin.expected.reason)
    })
  }
})

// ---- R3-05 review near-miss: a lossy twin request body (may hide the probe canary) never seals as served ----

/** The twin's sealed header carries the control token; its body is whole, or kept only pre-parsed (lossy). */
function oobTwinBodyCase(lossy: boolean): CausalAdapterEvaluation {
  const urls = { urls: [`${LISTENER}/cb/${PROBE_TOKEN}`] }
  const ctrl: Raw = {
    method: 'POST',
    pathAndQuery: '/api/webhooks',
    role: 'member',
    requestHeaders: {
      ...plane('attacker'),
      'content-type': 'application/json',
      'x-callback': `${LISTENER}/cb/${CONTROL_TOKEN}`,
    },
    ...(lossy ? { requestJson: urls } : { requestBody: JSON.stringify({ urls: [] }) }),
    ...jsonRes(201, { id: 'w-1' }),
  }
  const s = seal([
    ['ctrl', at(100, ctrl)],
    ['probe', at(200, store([PROBE_TOKEN]))],
  ])
  const e: OobCustodyEvidence = {
    family: 'oob_custody',
    probe: s.arm('probe'),
    window: { kind: 'direct_trigger' },
    callback: {
      canary: minted(PROBE_TOKEN),
      arms: { kind: 'direct_trigger', trigger: span('probe', 200) },
      control: {
        kind: 'observed',
        canary: minted(CONTROL_TOKEN),
        arms: { kind: 'direct_trigger', trigger: span('ctrl', 100) },
      },
      addressClass: 'unattested',
      externalBase: 'attested_private',
      listener: {
        hits: [{ token: PROBE_TOKEN, protocol: 'https', peer: 'external', receivedAtMs: 205 }],
        watchUntilMs: 400,
      },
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
    },
    controlTwin: { kind: 'direct_trigger', trigger: s.arm('ctrl') },
    premises: [],
  }
  return adaptOobCustody(e, s.p)
}

const REVIEW_ROUTES = {
  oob_whole_twin_body: () => oobTwinBodyCase(false),
  oob_lossy_twin_body: () => oobTwinBodyCase(true),
} as const satisfies Record<string, () => Outcome>
const REVIEW_CASE = 'r305-c95-review-oob-lossy-twin-body-fp'
const reviewCorpus = readRepoJson(`tests/parity/corpus/${REVIEW_CASE}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly sealedControlPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly route: keyof typeof REVIEW_ROUTES
    readonly expected: { readonly confirmed: boolean; readonly reason?: string }
  }[]
}

describe('R3-05 review: a lossy OOB control twin request body fails closed (corpus pins)', () => {
  test('the review case is a rejecting FP pin routing every review route', () => {
    assert.equal(reviewCorpus.id, REVIEW_CASE)
    assert.equal(reviewCorpus.side, 'fp')
    assert.equal(reviewCorpus.expected.confirmed, false)
    const routes = reviewCorpus.sealedControlPins.map(p => p.route)
    assert.deepEqual(new Set(routes), new Set(Object.keys(REVIEW_ROUTES)))
  })
  for (const pin of reviewCorpus.sealedControlPins) {
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const r = REVIEW_ROUTES[pin.route]()
      if (pin.expected.confirmed) assert.equal(r.ok, true, JSON.stringify(r))
      else assert.equal(reasonOf(r), pin.expected.reason)
    })
  }
})

// ---- R3-05 review 2 near-miss: a stored-trigger control twin interleaved after the probe's store ----

const syncTrigger = (who: string): Raw => ({
  method: 'POST',
  pathAndQuery: '/api/notes/n-1/sync',
  role: 'member',
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: '{}',
  ...jsonRes(200, { ok: true }),
})
type StoredTwinVariant = 'control_first' | 'interleaved' | 'other_trigger_principal'
/**
 * The declared spans always claim the whole control twin ran first; the sealed host order and principals decide. An
 * interleaved control trigger runs after the probe's store, so it may fetch the probe canary itself.
 */
function oobStoredTwinCase(v: StoredTwinVariant): CausalAdapterEvaluation {
  const ctrlWrite: Step = ['ctrl-w', at(100, store([CONTROL_TOKEN]))]
  const ctrlTrig: Step = [
    'ctrl-t',
    at(120, syncTrigger(v === 'other_trigger_principal' ? 'attacker' : 'owner')),
  ]
  const probeWrite: Step = ['probe', at(200, store([PROBE_TOKEN]))]
  const probeTrig: Step = ['probe-t', at(300, syncTrigger('owner'))]
  const s = seal(
    v === 'interleaved'
      ? [ctrlWrite, probeWrite, ctrlTrig, probeTrig]
      : [ctrlWrite, ctrlTrig, probeWrite, probeTrig],
  )
  const e: OobCustodyEvidence = {
    family: 'oob_custody',
    probe: s.arm('probe'),
    window: { kind: 'stored_trigger', trigger: s.arm('probe-t') },
    callback: {
      canary: minted(PROBE_TOKEN),
      arms: { kind: 'stored_trigger', write: span('probe', 200), trigger: span('probe-t', 300) },
      control: {
        kind: 'observed',
        canary: minted(CONTROL_TOKEN),
        arms: { kind: 'stored_trigger', write: span('ctrl-w', 100), trigger: span('ctrl-t', 120) },
      },
      addressClass: 'disjoint_public_external_private_internal',
      externalBase: 'attested_private',
      listener: {
        hits: [{ token: PROBE_TOKEN, protocol: 'https', peer: 'external', receivedAtMs: 350 }],
        watchUntilMs: 600,
      },
      // P2-2B-Pre-5k4: a stored trigger confirms only on a kernel-derived tier (blind custody fails closed).
      boundary: imdsTierCustody(),
    },
    controlTwin: { kind: 'stored_trigger', write: s.arm('ctrl-w'), trigger: s.arm('ctrl-t') },
    premises: [],
  }
  return adaptOobCustody(e, s.p)
}

const REVIEW2_ROUTES = {
  oob_stored_twin_control_first: () => oobStoredTwinCase('control_first'),
  oob_stored_twin_interleaved: () => oobStoredTwinCase('interleaved'),
  oob_stored_twin_other_trigger_principal: () => oobStoredTwinCase('other_trigger_principal'),
} as const satisfies Record<string, () => Outcome>
const REVIEW2_CASE = 'r305-c95-review2-oob-interleaved-stored-twin-fp'
const review2Corpus = readRepoJson(`tests/parity/corpus/${REVIEW2_CASE}.json`) as {
  readonly id: string
  readonly side: string
  readonly expected: { readonly confirmed: boolean }
  readonly sealedControlPins: readonly {
    readonly id: string
    readonly side: 'tp' | 'fp'
    readonly route: keyof typeof REVIEW2_ROUTES
    readonly expected: {
      readonly confirmed: boolean
      readonly reason?: string
      readonly code?: string
    }
  }[]
}

describe('R3-05 review 2: a stored-trigger OOB control twin is ordered and shaped on the seal (corpus pins)', () => {
  test('the review case is a rejecting FP pin routing every review route', () => {
    assert.equal(review2Corpus.id, REVIEW2_CASE)
    assert.equal(review2Corpus.side, 'fp')
    assert.equal(review2Corpus.expected.confirmed, false)
    const routes = review2Corpus.sealedControlPins.map(p => p.route)
    assert.deepEqual(new Set(routes), new Set(Object.keys(REVIEW2_ROUTES)))
    assert.equal(
      (readRepoJson(`tests/parity/pin-signatures/${REVIEW2_CASE}.json`) as { id: string }).id,
      REVIEW2_CASE,
    )
  })
  for (const pin of review2Corpus.sealedControlPins) {
    test(`${pin.side.toUpperCase()} ${pin.id}`, () => {
      const r = REVIEW2_ROUTES[pin.route]()
      if (pin.expected.confirmed) assert.equal(r.ok, true, JSON.stringify(r))
      else {
        assert.equal(reasonOf(r), pin.expected.reason)
        // The rejecting obligation is the sealed control-twin gate itself, not an earlier unrelated gate.
        assert.equal(!r.ok && (r.unsat as { code?: string }).code, pin.expected.code)
      }
    })
  }
})
