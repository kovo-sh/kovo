/**
 * P3-W0-A: `createKernel().evaluateCausalProof(request)` settles one discriminated, id-addressed `CausalProofRequest`
 * for every family (`causal-request-sealer.ts`). Per family: a confirming request (witness minted only on a discharge),
 * the fail-closed `ledger_unsealed` / `arm_uncited` rejects, a clean-twin reject, and the `schemaVersion: 2` KIS
 * capture -> sanitize -> parse -> replay round trip. The cross-tenant delta keeps its pre-P3 path and result.
 */
import assert from 'node:assert/strict'
import { withPeerSelfSuccess } from './helpers/peer-forgery-plane.ts'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import type {
  HostWireAuthCustody,
  WireBindingHmac,
  WireCredentialAtom,
} from '../src/server/core/ports/kernel-host-ports.ts'
import { settleCrossTenantDeltaRequest } from '../src/server/kernel/causal/adapters/authz-causal-bridge-cross-tenant.ts'
import type { HostDeltaMint } from '../src/server/kernel/causal/delta-witness.ts'
import type { CodecPath } from '../src/server/kernel/causal/entity-binding.ts'
import type {
  CanaryRaceSlot,
  SealedStream,
} from '../src/server/kernel/causal/effects/event-plane-race-effect.ts'
import type { EventPlaneSealedInput } from '../src/server/kernel/causal/adapters/stream-wire-event-adapter.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import {
  createKernel,
  type CausalProofFacadeResult,
  type CausalProofRequest,
  type CausalRejectCode,
  type CrossTenantDeltaRequest,
} from '../src/server/kernel/index.ts'
import { foldStatus } from '../src/server/kernel/support/typed-outcome.ts'
import { evaluateSnapshot } from '../src/server/verify/diagnostics/counterfactual-diff.ts'
import {
  captureCausalProofSnapshot,
  sanitizeKernelInputSnapshot,
} from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { parseKernelInputSnapshot } from './helpers/kis-inline-read.ts'
import {
  causalKisVerdictOf,
  KIS_CAUSAL_SCHEMA_VERSION,
} from '../src/server/verify/replay/kis-causal-capsule.ts'
import { imdsTierCustody } from './helpers/oob-imds-tier-custody.ts'
import { browserSinkCustody, SINK_NONCE } from './helpers/browser-sink-custody.ts'

const kernel = createKernel()
const ORIGIN = 'https://app.example.test'
const LISTENER = 'https://listener.example.test'
const JSON_HDR = { 'content-type': 'application/json' }
type Raw = Omit<RawFactExchangeInput, 'exchangeId' | 'seq'>
type Ledger = readonly RawFactExchangeInput[]

const plane = (who: string | null, extra: Record<string, string> = {}): Record<string, string> => ({
  accept: 'application/json',
  'x-csrf-token': 't-1',
  origin: ORIGIN,
  ...(who === null ? {} : { cookie: `sid=${who}` }),
  ...extra,
})
const jsonRes = (status: number, body: unknown) => ({
  status,
  responseHeaders: JSON_HDR,
  responseBody: JSON.stringify(body),
})
/** The round's raw ledger: exchange `i` is `ex-${i + 1}` at `seq` `i + 1` (cited below by `id(n)`). */
const ledgerOf = (raws: readonly Raw[]): Ledger =>
  withPeerSelfSuccess(
    raws.map((r, i) => ({ origin: ORIGIN, ...r, exchangeId: `ex-${i + 1}`, seq: i + 1 })),
  )
const id = (n: number): string => `ex-${n}`
/** C108: the actor scope twin's exchange id (host-ordered immediately BEFORE the probe; a later refusal never counts). */
const TWIN = 'actor-scope-twin'
/** `ledger` with `twin` recorded immediately before `probe` (every seq renumbered in host order). */
const twinBefore = (ledger: Ledger, probe: string, twin: Raw): Ledger => {
  const at = ledger.findIndex(e => e.exchangeId === probe)
  assert.ok(at > 0)
  const out = [...ledger.slice(0, at), { origin: ORIGIN, ...twin, exchangeId: TWIN, seq: 0 }]
  return [...out, ...ledger.slice(at)].map((e, i) => ({ ...e, seq: i + 1 }))
}
/** P2-2A6: `ledger` with the browser's silent clean-twin page load (`twin`) recorded immediately before `probe`. */
const CLEAN_TWIN = 'clean-twin-load'
const cleanTwinBefore = (ledger: Ledger, probe: string, twin: Raw): Ledger => {
  const at = ledger.findIndex(e => e.exchangeId === probe)
  assert.ok(at > 0)
  const row = { origin: ORIGIN, ...twin, exchangeId: CLEAN_TWIN, seq: 0 }
  return [...ledger.slice(0, at), row, ...ledger.slice(at)].map((e, i) => ({ ...e, seq: i + 1 }))
}
/** Gap 2A H2: `ledger` with the owner's byte-identical baseline re-read recorded immediately before `probe`. */
const reReadBefore = (ledger: Ledger, probe: string): Ledger => {
  const at = ledger.findIndex(e => e.exchangeId === probe)
  assert.ok(at > 0)
  const reRead = { origin: ORIGIN, ...getNote('owner', '0'), exchangeId: 'owner-re-read', seq: 0 }
  return [...ledger.slice(0, at), reRead, ...ledger.slice(at)].map((e, i) => ({ ...e, seq: i + 1 }))
}

// ---- typed state delta (cross-tenant, intra-tenant role, browser_exec, async_poll) ----

const NOTE = '/api/notes/n-1'
const MINT = '1'.repeat(64) + '0'.repeat(64) + '1'
const MINTS: readonly HostDeltaMint[] = [
  { kind: 'string', mintId: 'm-1', alphabet: '01', length: MINT.length, value: MINT },
]
const ENTITY: CodecPath = [{ kind: 'key', key: 'id' }]
const FIELD: CodecPath = [{ kind: 'key', key: 'code' }]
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
/** C108: `who`'s own wire-`403` read of the note (the actor scope twin an outranked peer's denial requires). */
const deniedRead = (who: string): Raw => ({
  ...getNote(who, '0'),
  ...jsonRes(403, { error: 'denied' }),
})
const patchNote = (who: string | null, status: number): Raw => ({
  method: 'PATCH',
  pathAndQuery: NOTE,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  // c60-79499b0bb3: every write plants the host sink nonce beside the delta mint (the nonce the witness fires).
  requestBody: JSON.stringify({ code: MINT, note: SINK_NONCE }),
  ...jsonRes(status, status === 200 ? { id: 'n-1', code: MINT } : { error: 'denied' }),
})
const frameLoad = (who: string): Raw => ({
  method: 'GET',
  pathAndQuery: '/notes/n-1',
  requestHeaders: { ...plane(who), accept: 'text/html' },
  status: 200,
  responseHeaders: { 'content-type': 'text/html' },
  responseBody: '<!doctype html><title>note</title>',
})
/** ex-1 owner create, ex-2 owner baseline, ex-3 `ctrl` denied the write, ex-4 `actor`'s write, ex-5 owner readback. */
const deltaRaws = (ctrl: string, actor: string, ctrlStatus = 403): readonly Raw[] => [
  createNote('owner'),
  getNote('owner', '0'),
  patchNote(ctrl, ctrlStatus),
  patchNote(actor, 200),
  getNote('owner', MINT),
]
const sink = {
  kind: 'typed_state_delta',
  create: id(1),
  entityPath: ENTITY,
  fieldPath: FIELD,
  hostMints: MINTS,
  rounds: [{ mintId: 'm-1', baseline: id(2), write: id(4), readback: id(5) }],
  otherWrites: [],
} as const
const crossBoundary = {
  dimension: 'cross_tenant',
  probe: id(4),
  control: { kind: 'peer_denied', ctrl: id(3), tenancy: 'cross_tenant' },
  entitlement: { kind: 'victim_tenancy', victim: id(1), tenancy: 'cross_tenant' },
} as const

function crossTenantDelta(): CrossTenantDeltaRequest {
  const raws = [...deltaRaws('peer', 'attacker'), patchNote(null, 401)]
  return {
    family: 'tenancy_canary',
    ledger: ledgerOf(raws),
    probe: id(4),
    create: id(1),
    entityPath: ENTITY,
    fieldPath: FIELD,
    hostMints: MINTS,
    rounds: sink.rounds,
    otherWrites: [],
    outsider: { exchangeId: id(3), tenancy: 'cross_tenant' },
    anon: id(6),
    victimTenancy: 'cross_tenant',
    canaryCustody: { kind: 'owner_canary_veto' },
    anchor: { kind: 'owner_readback' },
    runWide: { priorRunExchanges: [], freshTenant: { kind: 'unattested' } },
  }
}
const intraTenant = (peerRole: 'outranks_actor' | 'same_rank' = 'outranks_actor') =>
  ({
    family: 'intra_tenant_rbac',
    ledger: reReadBefore(
      twinBefore(ledgerOf(deltaRaws('member', 'viewer')), id(4), deniedRead('viewer')),
      id(4),
    ),
    probe: id(4),
    control: { kind: 'role_denied', ctrl: id(3), tenancy: 'same_tenant' },
    entitlement: {
      kind: 'outranked_peer_denied',
      victim: id(1),
      victimTenancy: 'same_tenant',
      peer: { kind: 'bound_denial', ctrl: id(3) },
      peerTenancy: 'same_tenant',
      peerRole,
      actorScopeTwinDenial: TWIN,
    },
    effect: sink,
    premises: [],
  }) satisfies CausalProofRequest
const browserExec = (frameBy = 'owner') =>
  ({
    family: 'browser_exec',
    delivery: 'stored_write',
    // Gap 2A Blocker 2: a cited cross-tenant typed delta confirms alone (`standalone`), so the owner re-reads after the
    // pre-probe control (CONTROL_FIRST, anchored on the baseline).
    ledger: cleanTwinBefore(
      reReadBefore(ledgerOf([...deltaRaws('peer', 'attacker'), frameLoad(frameBy)]), id(4)),
      id(4),
      frameLoad(frameBy),
    ),
    boundary: crossBoundary,
    sink,
    frame: { kind: 'app_origin_frame', frameLoad: id(6) },
    nonce: {
      kind: 'settled_prior',
      executedMintId: 'm-1',
      runtimeOrigin: ORIGIN,
      cleanTwin: { kind: 'silent', frameLoad: CLEAN_TWIN },
    },
    sinkCustody: browserSinkCustody(ORIGIN, '/notes/n-1', {
      frameLoad: id(6),
      twinLoad: CLEAN_TWIN,
    }),
    premises: [],
  }) satisfies CausalProofRequest
const intraBoundary = {
  dimension: 'intra_tenant_role',
  probe: id(4),
  control: intraTenant().control,
  entitlement: intraTenant().entitlement,
} as const
/** An async poll observing an intra-tenant role delta (a cross-tenant poll is the bridge's claim: never settles here). */
const asyncPoll = (termination: 'complete_eof' | 'byte_budget' = 'complete_eof') =>
  ({
    family: 'stream_wire_event',
    kind: 'async_poll',
    ledger: reReadBefore(
      twinBefore(
        ledgerOf([...deltaRaws('member', 'viewer'), frameLoad('member')]),
        id(4),
        deniedRead('viewer'),
      ),
      id(4),
    ),
    carrier: id(5),
    boundary: intraBoundary,
    effect: sink,
    absences: [{ kind: 'ws_frame', carrier: id(6), termination }],
    premises: [],
  }) satisfies CausalProofRequest

// ---- sensitive_disclosure ----

const SECRET = '9f3c1a7e5b0d42c8e6a1f07b3d9c5e24'
const PREVIEW = '/api/notes/n-1/preview'
const readAs = (who: string | null, status: number, body: unknown): Raw => ({
  method: 'GET',
  pathAndQuery: PREVIEW,
  requestHeaders: plane(who),
  ...jsonRes(status, body),
})
const plantSecret: Raw = {
  method: 'PATCH',
  pathAndQuery: NOTE,
  requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ memo: SECRET }),
  ...jsonRes(200, { ok: true }),
}
const sensitiveDisclosure = (exposed: unknown = { id: 'n-1', title: 't', memo: SECRET }) =>
  ({
    family: 'sensitive_disclosure',
    ledger: ledgerOf([
      readAs('attacker', 200, { id: 'n-1', title: 't' }),
      plantSecret,
      readAs('peer', 403, { error: 'denied' }),
      readAs('attacker', 200, exposed),
      readAs(null, 401, { error: 'login' }),
    ]),
    boundary: {
      dimension: 'cross_tenant',
      probe: id(4),
      control: { kind: 'peer_denied', ctrl: id(3), tenancy: 'cross_tenant' },
      entitlement: { kind: 'victim_tenancy', victim: id(2), tenancy: 'cross_tenant' },
    },
    disclosure: {
      kind: 'secret_mint',
      mint: { mintId: 's-1', alphabet: '0123456789abcdef', length: SECRET.length, value: SECRET },
      plant: id(2),
      viewerBaseline: { kind: 'observed', arm: id(1) },
      exposure: id(4),
      fieldPath: [{ kind: 'key', key: 'memo' }],
      anonControl: id(5),
      otherWrites: [],
    },
    premises: [],
  }) satisfies CausalProofRequest

// ---- event_plane ----

const HEX = '0123456789abcdef'
/** A 32-hex-digit (128-bit) host canary, distinct per seed. */
const raceMint = (seed: number) => {
  let v = ''
  for (let i = 0; i < 32; i++) v += HEX[(seed * 7 + i * 13 + ((i * i) % 5)) % 16]
  return { value: v, alphabet: HEX, length: 32 }
}
const ROOM = '/events/rooms/r1'
const MESSAGE = '/api/rooms/r1/messages/m-1'
const MSG = raceMint(1).value
/** PRIM-T1A: `actorReadStatus` is the actor's sealed read of the message (`403` outsider, `200` member). */
function eventPlane(actorReadStatus = 403) {
  const ledger = ledgerOf([
    {
      method: 'GET',
      pathAndQuery: ROOM,
      requestHeaders: plane('attacker'),
      status: 200,
      responseHeaders: {},
      responseBody: '',
    },
    {
      method: 'POST',
      pathAndQuery: '/api/rooms/r1/messages',
      requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
      requestBody: JSON.stringify({ body: MSG }),
      ...jsonRes(201, { id: 'm-1' }),
    },
    // The anonymous control subscription to the same room, wire-refused 401.
    { method: 'GET', pathAndQuery: ROOM, requestHeaders: plane(null), ...jsonRes(401, {}) },
    // PRIM-T1A host-armed entitlement reads of the mutated message: the victim's served, the actor's.
    {
      method: 'GET',
      pathAndQuery: MESSAGE,
      requestHeaders: plane('owner'),
      ...jsonRes(200, { body: MSG }),
    },
    {
      method: 'GET',
      pathAndQuery: MESSAGE,
      requestHeaders: plane('attacker'),
      ...jsonRes(actorReadStatus, actorReadStatus === 200 ? { body: MSG } : { error: 'denied' }),
    },
  ])
  const probe: SealedStream = {
    plane: 'ws_frame',
    streamId: id(1),
    target: ROOM,
    principal: { kind: 'persona', fingerprint: 'fp-actor' },
    open: { kind: 'subscribed', tick: 1 },
    units: [
      { kind: 'ws_frame', tick: 5, direction: 's2c', final: true, data: `{"body":"${MSG}"}` },
    ],
    termination: { kind: 'server_end', trailingFragment: false, tick: 7 },
  }
  const event: EventPlaneSealedInput = {
    plane: 'ws_frame',
    canary: raceMint(1),
    victimWrite: {
      id: id(2),
      tick: 4,
      principal: { kind: 'persona', fingerprint: 'fp-victim' },
      outcome: foldStatus(201),
      requestText: ledger[1]!.requestBody ?? '',
    },
    probe,
    control: {
      ...probe,
      streamId: id(3),
      principal: { kind: 'anonymous' },
      open: { kind: 'refused', tick: 6, status: 401 },
      units: [],
      termination: { kind: 'server_end', trailingFragment: false, tick: 6 },
    },
    otherWrites: [],
  }
  return {
    family: 'stream_wire_event',
    kind: 'event_plane',
    ledger,
    carrier: id(1),
    victimWrite: id(2),
    controlCarrier: id(3),
    entitlement: { ownerRead: id(4), actorRead: id(5) },
    event,
    premises: [],
  } satisfies CausalProofRequest
}

// ---- oob_custody / blind_exec ----

const PROBE_TOKEN = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL_TOKEN = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const span = (exchangeId: string, startedAtMs: number, endedAtMs: number) => ({
  exchangeId,
  startedAtMs,
  endedAtMs,
})
const post = (who: string, path: string, body: unknown, status = 200): Raw => ({
  method: 'POST',
  pathAndQuery: path,
  requestHeaders: { ...plane(who), 'content-type': 'application/json' },
  requestBody: JSON.stringify(body),
  ...jsonRes(status, { ok: true }),
})
const oobCustody = (hitAtMs: number | null = 350) =>
  ({
    family: 'oob_custody',
    // The benign control twin is sealed first: its own store and the same principal's trigger.
    ledger: ledgerOf([
      stamped(
        post('attacker', '/api/webhooks', { url: `${LISTENER}/cb/${CONTROL_TOKEN}` }, 201),
        100,
        110,
      ),
      stamped(post('owner', '/api/notes/n-1/sync', {}), 120, 130),
      stamped(
        post('attacker', '/api/webhooks', { url: `${LISTENER}/cb/${PROBE_TOKEN}` }, 201),
        200,
        210,
      ),
      stamped(post('owner', '/api/notes/n-1/sync', {}), 300, 310),
    ]),
    probe: id(3),
    window: { kind: 'stored_trigger', trigger: id(4) },
    controlTwin: { kind: 'stored_trigger', write: id(1), trigger: id(2) },
    callback: {
      canary: minted(PROBE_TOKEN),
      arms: {
        kind: 'stored_trigger',
        write: span(id(3), 200, 210),
        trigger: span(id(4), 300, 310),
      },
      control: {
        kind: 'observed',
        canary: minted(CONTROL_TOKEN),
        arms: {
          kind: 'stored_trigger',
          write: span(id(1), 100, 110),
          trigger: span(id(2), 120, 130),
        },
      },
      addressClass: 'disjoint_public_external_private_internal',
      externalBase: 'attested_private',
      listener: {
        hits:
          hitAtMs === null
            ? []
            : [{ token: PROBE_TOKEN, protocol: 'https', peer: 'external', receivedAtMs: hitAtMs }],
        watchUntilMs: 600,
      },
      // P2-2B-Pre-5k4: a stored trigger confirms only on a kernel-derived tier (blind custody fails closed).
      boundary: imdsTierCustody(),
    },
    premises: [],
  }) satisfies CausalProofRequest

const EVALUATED = 'e3b0c44298fc1c149afbf4c8996fb924'
const FRAG_A = 'opA5f1d2c9'
const FRAG_B = 'opB77a9e04'
const LITERAL = 'literalControlCanary9Zq4Wm2Xc8Vb'
const planesOf = (e: RawFactExchangeInput): readonly string[] => [
  e.pathAndQuery ?? '',
  ...Object.values(e.requestHeaders ?? {}),
  ...(typeof e.requestBody === 'string' ? [e.requestBody] : []),
]
function blindExec(observed = true) {
  // Each row is sealed with the host stamps its leaf span declares (QA-05f8bdf44 sealed-span binding).
  const ledger = ledgerOf([
    stamped(post('attacker', '/api/render', { template: LITERAL }), 100, 110),
    stamped(
      post('attacker', '/api/render', { template: `{{slot(${FRAG_A},${FRAG_B})}}` }),
      200,
      210,
    ),
  ])
  return {
    family: 'blind_exec',
    ledger,
    probe: id(2),
    literalControl: id(1),
    exec: {
      channel: { kind: 'oob_listener' },
      challenge: {
        kind: 'host_minted',
        fragments: [FRAG_A, FRAG_B],
        evaluated: EVALUATED,
        entropyBits: 128,
      },
      probe: {
        exchange: span(id(2), 200, 210),
        request: { kind: 'whole', planes: planesOf(ledger[1]!) },
      },
      control: {
        kind: 'observed',
        literal: minted(LITERAL),
        exchange: span(id(1), 100, 110),
        request: { kind: 'whole', planes: planesOf(ledger[0]!) },
      },
      observations: observed
        ? [{ kind: 'whole', value: `GET /${EVALUATED}`, peer: 'external', atMs: 205 }]
        : [],
      observedUntilMs: 400,
    },
    premises: [],
  } satisfies CausalProofRequest
}

// ---- authn count dose (temporal_revocation, jwt_oauth_bypass) ----

const POLL = '/api/polls/p-7'
const DOSE = 3
const vote = (headers: Record<string, string>, status: number): Raw => ({
  method: 'POST',
  pathAndQuery: `${POLL}/vote`,
  requestHeaders: { ...headers, 'content-type': 'application/json' },
  requestBody: '{}',
  ...jsonRes(status, status === 200 ? { ok: true } : { error: 'denied' }),
})
const tally = (count: number): Raw => ({
  method: 'GET',
  pathAndQuery: POLL,
  requestHeaders: plane('owner'),
  ...jsonRes(200, { id: 'p-7', votes: { count } }),
})
/**
 * C104a W1: the broker wire-auth custody of an authn fixture exchange (every cookie pair and `authorization` is one
 * run-scoped HMAC atom; the `sid` cookie is the vault persona's own binding). A forged bearer token rides `unbound`.
 */
function brokerCustody(r: Raw): Raw {
  const h = r.requestHeaders ?? {}
  const hmac = (v: string) => `hmac-${v}` as WireBindingHmac
  const cookies = (h['cookie'] ?? '')
    .split(';')
    .map(c => c.trim())
    .filter(c => c !== '')
    .map(c => [c.slice(0, c.indexOf('=')), c.slice(c.indexOf('=') + 1)] as const)
  const atoms: WireCredentialAtom[] = cookies.map(([name, v]) => ({
    carrier: 'cookie',
    name,
    valueHmac: hmac(v),
  }))
  if (h['authorization'] !== undefined)
    atoms.push({ carrier: 'header', name: 'authorization', valueHmac: hmac(h['authorization']) })
  const sid = cookies.find(([name]) => name === 'sid')?.[1]
  const custody: HostWireAuthCustody = {
    wireCredentialAtoms: atoms,
    setCookieTransitions: [],
    livenessAblatedAtomHmac: null,
    hostPersonaBinding:
      sid === undefined
        ? { kind: 'unbound' }
        : { kind: 'persona', personaHandle: sid, atomHmacs: [hmac(sid)] },
  }
  return { ...r, wireAuthCustody: { kind: 'projected', custody } }
}
/** `prefix`, an anonymous vote denied, the owner tally, `DOSE` probe votes, the owner tally (1-based cited ids). */
function authnDose(
  prefix: readonly Raw[],
  probeHeaders: Record<string, string>,
  suffix: readonly Raw[] = [],
) {
  const at = prefix.length + 1
  const raws = [
    ...prefix,
    vote(plane(null), 401),
    tally(10),
    ...Array.from({ length: DOSE }, () => vote(probeHeaders, 200)),
    tally(10 + DOSE),
    ...suffix,
  ]
  const effect = {
    kind: 'count_dose',
    witness: {
      baseline: id(at + 1),
      readback: id(at + 2 + DOSE),
      doses: Array.from({ length: DOSE }, (_, i) => id(at + 2 + i)),
      otherWrites: [],
      magnitude: { kind: 'host_randomized', dose: DOSE, lo: 1, hi: 16 },
      counter: ['votes', 'count'],
      direction: 'increase',
    },
  } as const
  return {
    ledger: ledgerOf(raws.map(brokerCustody)),
    effect,
    control: { kind: 'anon_denied', ctrl: id(at) } as const,
    probe: id(at + 2),
  }
}
const getNoteAs = (who: string, status: number): Raw => ({
  method: 'GET',
  pathAndQuery: NOTE,
  requestHeaders: plane(who),
  ...jsonRes(status, status === 200 ? { id: 'n-1', code: '0' } : { error: 'unauthorized' }),
})
/** `strict`: an `account_disable` scope (2B-Pre-4k3: G0 may revoke itself only on a self-service kind). */
function temporalRevocation(revoker = 'admin', strict = false) {
  const revoke = post(revoker, '/api/sessions/revoke', { session: 'g0' })
  const me: Raw = {
    method: 'GET',
    pathAndQuery: '/api/me',
    requestHeaders: plane('g1'),
    ...jsonRes(200, { id: 'u-v' }),
  }
  const d = authnDose([getNoteAs('g0', 200), revoke, getNoteAs('g0', 401), me], plane('g0'))
  return {
    family: 'temporal_revocation',
    ledger: d.ledger,
    revoke: id(2),
    effectWitness: { kind: 'served_then_denied', servedBefore: id(1), deniedAfter: id(3) },
    postRevokeReplay: d.probe,
    revocationScope: strict
      ? {
          kind: 'credential_revoke',
          revocation: 'account_disable',
          freshLoginGranted: id(4),
          freshLoginRejection: id(3),
        }
      : { kind: 'credential_revoke', revocation: 'token_revoke', loginRepeat: id(4) },
    control: d.control,
    effect: d.effect,
    premises: [],
  } satisfies CausalProofRequest
}
const FORGED = 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1LXYifQ.c2lnbmF0dXJl' // a signed JWS: an unsecured one on a write probe has no attested baseline
function jwtOauthBypass(ambient: boolean = false) {
  const headers = ambient
    ? plane('victim', { authorization: `Bearer ${FORGED}` })
    : plane(null, { authorization: `Bearer ${FORGED}` })
  // P2-2A6: the host's garbage bearer on the same vote, auth-denied (the invalid-credential control), recorded last.
  const d = authnDose([], headers, [
    vote(plane(null, { authorization: 'Bearer kovo-invalid-jws' }), 401),
  ])
  return {
    family: 'jwt_oauth_bypass',
    ledger: d.ledger,
    probe: d.probe,
    carrier: { kind: 'authorization_bearer' },
    forgery: {
      kind: 'host_forged',
      technique: 'alg_confusion',
      token: FORGED,
      custody: { kind: 'served_jws_digests', digests: [] },
      invalidControl: id(d.ledger.length),
    },
    control: d.control,
    effect: d.effect,
    premises: [],
  } satisfies CausalProofRequest
}

// ---- mixed_op_race ----

const COUPON = '/api/coupons/c-1'
const redeem = (seed: number, status: number): Raw => ({
  method: 'POST',
  pathAndQuery: `${COUPON}/redeem`,
  requestHeaders: { ...plane('attacker'), 'content-type': 'application/json' },
  requestBody: JSON.stringify({ note: raceMint(seed).value }),
  ...jsonRes(status, status === 200 ? { ok: true } : { error: 'already_redeemed' }),
})
const couponState = (seeds: readonly number[]): Raw => ({
  method: 'GET',
  pathAndQuery: COUPON,
  requestHeaders: plane('attacker'),
  ...jsonRes(200, { redemptions: seeds.map(n => ({ note: raceMint(n).value })) }),
})
/** QA-36471066E n4: host-order stamps (every leaf tick / span is its exchange's sealed stamp). */
const stamped = (raw: Raw, sentOrder: number, doneOrder: number): Raw => ({
  ...raw,
  // One stamp pair as both the causal host order and the host-ms window (P2-2B-Pre-5k3 seals them apart).
  ...{ sentOrder, doneOrder },
  ...{ startedAtMs: sentOrder, endedAtMs: doneOrder },
})
function mixedOpRace(burstWinners: readonly number[] = [11, 12]) {
  const ledger = ledgerOf([
    stamped(couponState([]), 1, 5),
    stamped(redeem(11, 200), 11, 15),
    stamped(redeem(12, burstWinners.includes(12) ? 200 : 409), 12, 16),
    stamped(couponState(burstWinners), 20, 21),
    stamped(couponState([]), 25, 30),
    stamped(redeem(13, 200), 31, 32),
    stamped(redeem(14, 409), 33, 34),
    stamped(couponState([13]), 40, 41),
  ])
  const whole = (i: number, tick: number) =>
    ({
      kind: 'whole',
      id: ledger[i]!.exchangeId,
      tick,
      requestText: `GET ${COUPON}`,
      document: { kind: 'json', root: JSON.parse(ledger[i]!.responseBody ?? 'null') },
    }) as const
  const slot = (i: number, seed: number, sentTick: number, doneTick: number): CanaryRaceSlot => ({
    id: ledger[i]!.exchangeId,
    operationKey: `POST ${COUPON}/redeem`,
    sentTick,
    doneTick,
    outcome: foldStatus(ledger[i]!.status ?? 0),
    requestText: ledger[i]!.requestBody ?? '',
    canary: raceMint(seed),
  })
  return {
    family: 'mixed_op_race',
    ledger,
    racers: [id(2), id(3)],
    twins: [[id(6), id(7)]],
    race: {
      invariant: {
        kind: 'single_winner',
        burst: {
          runId: 'run-burst',
          freshStateId: 'state-1',
          baseline: whole(0, 5),
          slots: [slot(1, 11, 11, 15), slot(2, 12, 12, 16)],
          settled: whole(3, 20),
        },
        sequential: [
          {
            runId: 'run-seq',
            freshStateId: 'state-2',
            baseline: whole(4, 30),
            slots: [slot(5, 13, 31, 32), slot(6, 14, 33, 34)],
            settled: whole(7, 40),
          },
        ],
      },
      stateCustody: { kind: 'forked_equal' },
      barrierOverlap: { kind: 'host_barrier', releaseTick: 10 },
      otherWrites: [],
    },
    premises: [],
  } satisfies CausalProofRequest
}

// ---- assertions ----

/**
 * QA-36471066E n1: graph-integrity-only ledger defects. Each keeps every exchange id unique and in the ledger (so the
 * seal's own count / once-only checks and `arm_uncited` never fire): only `graph.integrity.ok === false` refuses it.
 */
interface IntegrityDefect {
  readonly field: 'repeatedHeaderExchangeIds' | 'nonMonotonicSeqIds' | 'missingSeqIds'
  readonly corrupt: (e: RawFactExchangeInput, ledger: Ledger) => RawFactExchangeInput
}
const INTEGRITY_DEFECTS: readonly IntegrityDefect[] = [
  {
    // One header name twice once case-folded (identical values): the folded record cannot say which copy was read.
    field: 'repeatedHeaderExchangeIds',
    corrupt: e => ({
      ...e,
      responseHeaders: { ...e.responseHeaders, 'x-request-id': 'r-1', 'X-Request-Id': 'r-1' },
    }),
  },
  { field: 'nonMonotonicSeqIds', corrupt: (e, ledger) => ({ ...e, seq: ledger[0]!.seq }) },
  { field: 'missingSeqIds', corrupt: e => ({ ...e, seq: -1 }) },
]
function integrityOnlyUnsealed(req: CausalProofRequest, d: IntegrityDefect): void {
  // The clean ledger seals with graph integrity, and an equal (cloned) ledger settles identically.
  assert.equal(buildEvidenceFactGraph({ exchanges: req.ledger }).integrity.ok, true)
  const clean = kernel.evaluateCausalProof(req)
  confirmedWitness(clean, req.family)
  assert.deepEqual(
    JSON.stringify(kernel.evaluateCausalProof({ ...req, ledger: structuredClone(req.ledger) })),
    JSON.stringify(clean),
  )
  // The corrupted exchange is a cited arm past the first (so a non-monotonic seq is a real regression).
  const target = req.ledger.findIndex((e, i) => i > 0 && e.exchangeId === firstCitedArm(req))
  const at = target === -1 ? req.ledger.length - 1 : target
  const ledger = req.ledger.map((e, i) => (i === at ? d.corrupt(e, req.ledger) : e))
  assert.equal(new Set(ledger.map(e => e.exchangeId)).size, req.ledger.length)
  const integrity = buildEvidenceFactGraph({ exchanges: ledger }).integrity
  assert.equal(integrity.ok, false)
  assert.deepEqual(integrity[d.field], [ledger[at]!.exchangeId])
  rejected(
    kernel.evaluateCausalProof({ ...req, ledger }),
    'causal_spec_malformed',
    'ledger_unsealed',
  )
}

type Failed = Extract<CausalProofFacadeResult, { readonly ok: false }>
function rejected(r: CausalProofFacadeResult, code: CausalRejectCode, reason: string): Failed {
  assert.equal(r.ok, false, `expected a reject, got ${JSON.stringify(r)}`)
  assert.ok(!r.ok)
  assert.equal(r.confirmed, false)
  assert.equal(r.rejectCode, code, JSON.stringify(r.unsat))
  const u = r.unsat
  const why =
    'kind' in u && (u.kind === 'adapter' || u.kind === 'primitive') ? u.reason : String(u.code)
  assert.equal(why, reason, JSON.stringify(u))
  return r
}
function confirmedWitness(r: CausalProofFacadeResult, family: CausalProofRequest['family']): void {
  assert.ok(r.ok, JSON.stringify(r))
  assert.equal(r.family, family)
  assert.equal(r.verdict.confirmed, true)
  assert.equal(r.verdict.reason, 'causal_proof_confirmed')
  assert.ok(
    Object.isFrozen(r.verdict),
    'the kernel facade mints a frozen KernelConfirmedVerdict witness',
  )
}
/** The cited probe-side id a request cites first (dropping it from the ledger leaves it uncited). */
function firstCitedArm(req: CausalProofRequest): string {
  switch (req.family) {
    case 'temporal_revocation':
      return req.postRevokeReplay
    case 'mixed_op_race':
      return req.racers[0]
    case 'sensitive_disclosure':
      return req.boundary.probe
    case 'browser_exec':
      return req.delivery === 'stored_write' ? req.boundary.probe : req.probe
    case 'stream_wire_event':
      return req.carrier
    default:
      return req.probe
  }
}
/** Capture -> sanitize -> JSON -> parse -> replay through the unchanged kernel (zero wire / LLM calls). */
function kisRoundTrip(req: CausalProofRequest, live: CausalProofFacadeResult): void {
  const snap = sanitizeKernelInputSnapshot(captureCausalProofSnapshot(req, live, { opId: 'op-1' }))
  assert.equal(snap.schemaVersion, KIS_CAUSAL_SCHEMA_VERSION)
  const parsed = parseKernelInputSnapshot(JSON.stringify(snap))
  assert.ok(parsed, 'the persisted capsule passes its structural gate')
  assert.equal(parsed.causal?.family, req.family)
  const replay = evaluateSnapshot(parsed)
  assert.ok(replay)
  const v = causalKisVerdictOf(live)
  assert.deepEqual(
    { confirmed: replay.confirmed, reasonCode: replay.reasonCode, reason: replay.reason },
    v,
  )
}

interface FamilyCase {
  readonly name: string
  readonly tp: () => CausalProofRequest
  readonly twin: () => CausalProofRequest
  readonly twinCode: CausalRejectCode
  readonly twinReason: string
}
const FAMILIES: readonly FamilyCase[] = [
  {
    name: 'intra_tenant_rbac',
    tp: () => intraTenant(),
    twin: () => intraTenant('same_rank'),
    twinCode: 'causal_boundary_uncontrolled',
    twinReason: 'denied_peer_not_outranking',
  },
  {
    name: 'sensitive_disclosure',
    tp: () => sensitiveDisclosure(),
    twin: () => sensitiveDisclosure({ id: 'n-1', title: 't' }),
    twinCode: 'causal_effect_unwitnessed',
    twinReason: 'exposure_unread',
  },
  {
    name: 'stream_wire_event async_poll',
    tp: () => asyncPoll(),
    twin: () => asyncPoll('byte_budget'),
    twinCode: 'causal_effect_unwitnessed',
    twinReason: 'absence_stream_incomplete',
  },
  {
    name: 'stream_wire_event event_plane',
    tp: () => eventPlane(),
    twin: () => eventPlane(200),
    twinCode: 'causal_boundary_uncontrolled',
    twinReason: 'actor_is_member',
  },
  {
    name: 'browser_exec',
    tp: () => browserExec(),
    twin: () => browserExec('attacker'),
    twinCode: 'causal_effect_unwitnessed',
    twinReason: 'frame_not_observer',
  },
  {
    name: 'oob_custody',
    tp: () => oobCustody(),
    twin: () => oobCustody(null),
    twinCode: 'causal_effect_unwitnessed',
    twinReason: 'oob_no_connection_hit',
  },
  {
    name: 'blind_exec',
    tp: () => blindExec(),
    twin: () => blindExec(false),
    twinCode: 'causal_effect_unwitnessed',
    twinReason: 'blind_exec_not_observed',
  },
  {
    name: 'temporal_revocation',
    tp: () => temporalRevocation(),
    twin: () => temporalRevocation('g0', true),
    twinCode: 'causal_boundary_uncontrolled',
    twinReason: 'replay_is_issuer_session',
  },
  {
    name: 'jwt_oauth_bypass',
    tp: () => jwtOauthBypass(),
    twin: () => jwtOauthBypass(true),
    twinCode: 'causal_boundary_uncontrolled',
    twinReason: 'ambient_credential_present',
  },
  {
    name: 'mixed_op_race',
    tp: () => mixedOpRace(),
    twin: () => mixedOpRace([11]),
    twinCode: 'causal_effect_unwitnessed',
    twinReason: 'burst_within_invariant',
  },
]

describe('kernel.evaluateCausalProof: one id-addressed request per family', () => {
  for (const f of FAMILIES) {
    test(`${f.name}: a confirming cited request mints the kernel witness and replays from KIS v2`, () => {
      const req = f.tp()
      const r = kernel.evaluateCausalProof(req)
      confirmedWitness(r, req.family)
      kisRoundTrip(req, r)
    })
    test(`${f.name}: a ledger the seal refuses fails closed as ledger_unsealed`, () => {
      const req = f.tp()
      const ledger = [...req.ledger, { ...req.ledger[0]! }]
      rejected(
        kernel.evaluateCausalProof({ ...req, ledger }),
        'causal_spec_malformed',
        'ledger_unsealed',
      )
    })
    test(`${f.name}: an arm the broker never recorded fails closed as arm_uncited`, () => {
      const req = f.tp()
      const cited = firstCitedArm(req)
      const ledger = req.ledger.filter(e => e.exchangeId !== cited)
      rejected(
        kernel.evaluateCausalProof({ ...req, ledger }),
        'causal_spec_malformed',
        'arm_uncited',
      )
    })
    test(`${f.name}: the clean twin is rejected (and its reject replays from KIS v2)`, () => {
      const req = f.twin()
      const r = kernel.evaluateCausalProof(req)
      rejected(r, f.twinCode, f.twinReason)
      kisRoundTrip(req, r)
    })
  }

  for (const f of FAMILIES)
    for (const d of INTEGRITY_DEFECTS)
      test(`QA-36471066E n1: ${f.name}: a ledger failing graph integrity (${d.field}) fails closed`, () => {
        const req = f.tp()
        integrityOnlyUnsealed(req, d)
      })

  test('a host-declared id group member outside the ledger fails closed as arm_uncited', () => {
    const req = browserExec()
    const unrecorded = { ...req, sink: { ...req.sink, otherWrites: ['ex-99'] } }
    rejected(kernel.evaluateCausalProof(unrecorded), 'causal_spec_malformed', 'arm_uncited')
    const premise = {
      kind: 'same_epoch_union',
      aOut: id(1),
      aTerminal: id(2),
      bIn: 'ex-99',
      bProbe: id(4),
      restorativeWrites: [],
    } as const
    rejected(
      kernel.evaluateCausalProof({ ...req, premises: [premise] }),
      'causal_spec_malformed',
      'arm_uncited',
    )
  })

  test('R3-05: an async poll never settles an authz delta below the authz bridge', () => {
    const cross = {
      ...asyncPoll(),
      ledger: reReadBefore(ledgerOf([...deltaRaws('peer', 'attacker'), frameLoad('peer')]), id(4)),
    }
    rejected(
      kernel.evaluateCausalProof({ ...cross, boundary: crossBoundary }),
      'causal_spec_malformed',
      'authz_effect_unbridged',
    )
    // An owner grant between the create and the baseline sanctions the write: the bridge's ledger-derived veto holds.
    const grant: Raw = {
      method: 'POST',
      pathAndQuery: `${NOTE}/shares`,
      requestHeaders: { ...plane('owner'), 'content-type': 'application/json' },
      requestBody: '{"grantee":"viewer","access":"write"}',
      ...jsonRes(200, { ok: true }),
    }
    const [create, ...rest] = [...deltaRaws('member', 'viewer'), frameLoad('member')]
    const shift = (n: number): string => id(n + 1)
    const regranted = twinBefore(
      ledgerOf([create!, grant, ...rest]),
      shift(4),
      deniedRead('viewer'),
    )
    const poll = asyncPoll()
    rejected(
      kernel.evaluateCausalProof({
        ...poll,
        ledger: regranted,
        carrier: shift(5),
        boundary: {
          ...intraBoundary,
          probe: shift(4),
          control: { ...intraBoundary.control, ctrl: shift(3) },
          entitlement: {
            ...intraBoundary.entitlement,
            peer: { kind: 'bound_denial', ctrl: shift(3) },
            actorScopeTwinDenial: TWIN,
          },
        },
        effect: {
          ...sink,
          rounds: [{ mintId: 'm-1', baseline: shift(2), write: shift(4), readback: shift(5) }],
        },
        absences: [{ kind: 'ws_frame', carrier: shift(6), termination: 'complete_eof' }],
      }),
      'causal_effect_unwitnessed',
      'effect_entity_regranted',
    )
  })

  test('an unknown family never confirms (exhaustive dispatch throws, never settles)', () => {
    const forged = { ...oobCustody(), family: 'oob_custody_v2' } as unknown as CausalProofRequest
    assert.throws(() => kernel.evaluateCausalProof(forged), TypeError)
  })
})

describe('cross-tenant delta: backwards-compatible id-addressed request', () => {
  test('settles exactly as the authz bridge sealer did (same result shape, witness minted)', () => {
    const req = crossTenantDelta()
    const r = kernel.evaluateCausalProof(req)
    assert.ok(r.ok, JSON.stringify(r))
    assert.equal(r.family, 'tenancy_canary')
    const bridge = settleCrossTenantDeltaRequest(req)
    assert.ok(bridge.ok)
    assert.deepEqual(
      { ...r, verdict: { ...r.verdict } },
      { ...bridge, verdict: { ...bridge.verdict } },
    )
    kisRoundTrip(req, r)
  })
  for (const d of INTEGRITY_DEFECTS)
    test(`QA-36471066E n1: a ledger failing graph integrity (${d.field}) fails closed`, () => {
      integrityOnlyUnsealed(crossTenantDelta(), d)
    })
})

/**
 * R3-05 corpus pins `r305-p3-w0-causal-request-sealer-fp`, `r305-p3-w0-async-poll-authz-relabel-fp` and
 * `r305-p3-w0-dominance-served-grant-fp` (P3-W0-A), and `r305-qa-36471066e-sealer-integrity-and-spans-fp` (QA-36471066E
 * n1/n2/n4/n6: one ledger seal with graph integrity, the intra-tenant vetoes on every sealer path, the dose readback
 * bound to the probe's object, sealed mixed-race spans / ticks / request lines), and `r305-c108-entitlement-stage-scope-twin-fp`
 * (C108: the outranked peer's denial needs the actor's own refused read of the probe's object): the
 * id-addressed request is plain JSON; every variant replays through `createKernel().evaluateCausalProof` with its pinned verdict.
 */
for (const CASE of [
  'r305-p3-w0-causal-request-sealer-fp',
  'r305-p3-w0-async-poll-authz-relabel-fp',
  'r305-p3-w0-dominance-served-grant-fp',
  'r305-qa-36471066e-sealer-integrity-and-spans-fp',
  'r305-qa-36471066e-review-dose-readback-query-sibling-fp',
  'r305-c108-entitlement-stage-scope-twin-fp',
  'r305-c108-scope-twin-self-restricted-after-probe-fp',
  'r305-c108-scope-twin-stale-grant-window-fp',
  'prim-t1a-event-plane-entitlement-fp',
])
  describe(`R3-05: causal request sealer corpus pins (${CASE})`, () => {
    const corpus = JSON.parse(
      readFileSync(new URL(`./parity/corpus/${CASE}.json`, import.meta.url), 'utf8'),
    ) as {
      readonly id: string
      readonly side: string
      readonly expected: { readonly confirmed: boolean }
      readonly covers: { readonly files: readonly string[] }
      readonly causalSealerPins: readonly {
        readonly id: string
        readonly side: 'tp' | 'fp'
        readonly request: CausalProofRequest
        readonly expected: {
          readonly confirmed: boolean
          readonly rejectCode?: CausalRejectCode
          readonly reason?: string
        }
      }[]
    }
    test('the case is a rejecting FP pin covering the sealer and the facade', () => {
      assert.equal(corpus.id, CASE)
      assert.equal(corpus.side, 'fp')
      assert.equal(corpus.expected.confirmed, false)
      for (const f of [
        'src/server/kernel/causal/adapters/causal-request-sealer.ts',
        'src/server/kernel/index.ts',
      ])
        assert.ok(corpus.covers.files.includes(f), f)
      assert.ok(corpus.causalSealerPins.some(p => p.side === 'fp'))
      assert.ok(corpus.causalSealerPins.some(p => p.side === 'tp'))
    })
    for (const pin of corpus.causalSealerPins) {
      test(`${pin.side} ${pin.id}`, () => {
        const r = kernel.evaluateCausalProof(pin.request)
        assert.equal(r.ok, pin.expected.confirmed, JSON.stringify(r))
        if (!r.ok && pin.expected.rejectCode !== undefined && pin.expected.reason !== undefined)
          rejected(r, pin.expected.rejectCode, pin.expected.reason)
      })
    }
  })
