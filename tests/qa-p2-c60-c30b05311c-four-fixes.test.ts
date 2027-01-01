/**
 * @kernel
 * QA-P2 `c60-c30b05311c`: four kernel / codec fail-closed fixes.
 *
 * 1. `sameJar` (`wire-completeness.ts`): a `304` inherits a `200` body only when EVERY credential-bearing request header
 *    (the shared `CREDENTIAL_HEADERS` vocabulary: `x-api-key`, `proxy-authorization`, ... beside `cookie` /
 *    `authorization`) is equal on both, so principal B's `304` never reads principal A's cached `200`.
 * 2. `gateOf` (`oob-boundary-tier.ts`): on a `stored_trigger` the address-class writer gate reads the carrier writer's
 *    (the write arm's) sealed role as well as the trigger hop's; either privileged rejects.
 * 3. `oobBoundaryStage` (`oob-blind-exec-effect.ts`): the Tier A `internal_hit` readback is gated once, inside the
 *    derivation, on the probe hop's attested `followed` / `refused` flags (no second gate with both stamped `false`),
 *    so a co-hosted redirect readback confirms exactly where the blind `internal_redirect_boundary` tier for the same
 *    shape does. A stored co-hosted carrier stays closed at the leaf (`oob_address_class_unattested`), the admin-written
 *    disjoint carrier (`c60-f82cf577d9`) and every co-hosted shape missing its redirect or refusal still reject.
 * 4. `decodeGraphqlWsResponse` (`graphql-ws.ts`): an accepted upgrade whose opened operation never got a result frame
 *    (e.g. an auth / error close after `connection_init`) is never `ok`.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { describe, test } from 'node:test'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { writerPrivilegeOf } from '../src/server/verify/coding-prove/oob/causal-assembly.ts'
import type { OobBoundaryEvidence } from '../src/server/kernel/causal/effects/oob-blind-exec-effect.ts'
import { sealLiveEvidenceView } from '../src/server/kernel/evidence-view/seal.ts'
import { buildEvidenceFactGraph } from '../src/server/kernel/fact-graph/builder.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { createKernel } from '../src/server/kernel/index.ts'
import { decodeProtocolResponse } from '../src/server/protocol/operation-ir.ts'
import {
  buildOobCustodyCausalRequest,
  settleOobCustodyCausal,
  type OobCausalHostRound,
} from '../src/server/verify/coding-prove/prove-causal-oob-producer.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob/custody-snapshot.ts'
import type { ProveOobCallback } from '../src/server/verify/coding-prove/prove-host-ports.ts'
import { brokerArmIdentityOf } from './helpers/broker-arm-identity.ts'

// ---------------------------------------------------------------------------------------------------------------
// 1. sameJar: every credential-bearing request header binds the 304 to its 200 issuer.
// ---------------------------------------------------------------------------------------------------------------

const ORIGIN_A = 'https://app-a.example.invalid'
const OWNER_BODY = '{"id":"doc_7Qx","tenant_id":"tenant-a","title":"owner-only"}'
const ETAG = { etag: '"rev-9"' }
const INM = { 'if-none-match': '"rev-9"' }

function getEx(
  id: string,
  seq: number,
  status: number,
  body: string,
  reqHeaders: Readonly<Record<string, string>>,
  resHeaders: Readonly<Record<string, string>> = ETAG,
): RawFactExchangeInput {
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN_A,
    method: 'GET',
    pathAndQuery: '/api/docs/doc_7Qx',
    actorPersona: 'member_b',
    tenant: 'tenant-b',
    status,
    requestHeaders: { cookie: 'sid=shared', ...reqHeaders },
    attestedAuthHeaders: ['cookie'],
    responseHeaders: { 'content-type': 'application/json', ...resHeaders },
    responseBody: body,
  }
}

/** Whether the `304` (`nm`) inherited its `200` issuer's body (its JSON decodes) or stayed blind. */
function inherits(okHeaders: Record<string, string>, nmHeaders: Record<string, string>): boolean {
  const graph = buildEvidenceFactGraph({
    exchanges: [
      getEx('ok', 1, 200, OWNER_BODY, okHeaders),
      getEx('nm', 2, 304, '', { ...INM, ...nmHeaders }),
    ],
  })
  const view = sealLiveEvidenceView({
    kind: 'fact_exchanges',
    epoch: { id: 'ep-c30b' },
    custody: 'legacy_host_window',
    exchanges: graph.exchanges,
  })
  const ref = view.ref('nm')
  if ('suffix' in ref) return assert.fail(`nm: ${ref.suffix}`)
  return !('kind' in view.responseJson(ref))
}

describe('item 1: sameJar binds every credential-bearing header (@kernel)', () => {
  const CREDENTIAL_NAMES = [
    'x-api-key',
    'x-auth-token',
    'x-access-token',
    'x-session-token',
    'proxy-authorization',
  ] as const

  test('TP twin: an identical credential jar still inherits the 200 body', () => {
    assert.equal(inherits({}, {}), true)
    for (const name of CREDENTIAL_NAMES)
      assert.equal(inherits({ [name]: 'cred-a' }, { [name]: 'cred-a' }), true, name)
  })

  test("FP: principal B's 304 never inherits principal A's 200 when a credential header differs", () => {
    for (const name of CREDENTIAL_NAMES)
      assert.equal(inherits({ [name]: 'cred-a' }, { [name]: 'cred-b' }), false, name)
  })

  test('FP: a credential header present on only one side is a different jar', () => {
    for (const name of CREDENTIAL_NAMES) {
      assert.equal(inherits({ [name]: 'cred-a' }, {}), false, `${name} on the 200 only`)
      assert.equal(inherits({}, { [name]: 'cred-b' }), false, `${name} on the 304 only`)
    }
  })
})

// ---------------------------------------------------------------------------------------------------------------
// 2 + 3. Stored-trigger OOB: the one derivation gate reads the carrier writer and the trigger hop's attested flags.
// ---------------------------------------------------------------------------------------------------------------

const untapped = {
  kernel: createKernel(),
  kernelSnapshots: { kind: 'unavailable', reason: 'test_no_kis' },
  onCounter: undefined,
} as const
const RUN = 'run-oob-c30b-0001'
const ORIGIN = 'http://127.0.0.1:4999'
const LISTENER = 'http://collector.test/r'
const PROBE = 'probeCanaryAlpha7Q2mX9vL4kT8wN3z'
const CONTROL = 'controlCanaryBeta5R1nY6pJ2hD7sK0'
const SENTINEL = 'internalSentinelGamma3W8qR5tY1uI6oP'
const INTERNAL_SECRET = '5b9d2f4a6c8e0a1b3d5f7a9c1e3b5d70'
const COMPANION = 'readbackCompanionDelta4Hq8Lz2Vn6Tx'
const RB_SECRET = 'a3f1c9e07b2d4f6a8c1e3b5d7f9a0c2e'
const DIRECT_SENTINEL = 'directSentinelEpsilon9Kc3Vb7Nm1Qw5'
const DIRECT_ID = 'ex-direct'
const GRACE_MS = 15_000
const minted = (value: string) => ({ kind: 'host_minted', value, entropyBits: 128 }) as const
const sha256 = (s: string) => createHash('sha256').update(s).digest('hex')

type Custody = Extract<OobBoundaryEvidence, { kind: 'broker_custody' }>
type Receipt = Custody['sentinelReceipts'][number]
type Role = 'viewer' | 'member' | 'admin' | 'owner'
type AddressClass = OobCausalHostRound['addressClass']

const receipt = (over: Partial<Receipt>): Receipt => ({
  token: SENTINEL,
  tokenRunId: RUN,
  receiptKind: 'internal_hit',
  protocol: 'http',
  receivedAtMs: 2600,
  servedSecretSha256: sha256(INTERNAL_SECRET),
  ...over,
})
/** The broker's 3xx on the probe's own callback into the internal sentinel `to` (digest of that token). */
const hop = (to: string, at: number): Receipt =>
  receipt({
    token: PROBE,
    receiptKind: 'redirect_served',
    receivedAtMs: at,
    servedSecretSha256: sha256(to),
  })
const custody = (over: Partial<Custody>): OobBoundaryEvidence => ({
  kind: 'broker_custody',
  runId: RUN,
  spentTokens: [],
  readback: { kind: 'none' },
  sentinelReceipts: [],
  directInternal: { kind: 'none' },
  ...over,
})
/** The sealed direct-internal structural twin's broker custody (refused on the wire by its own status). */
const refusalTwin = (latestHitMs: number): Custody['directInternal'] => ({
  kind: 'refusal_twin',
  exchangeId: DIRECT_ID,
  sentinelToken: DIRECT_SENTINEL,
  observedUntilMs: 600 + latestHitMs + GRACE_MS,
  listenerReceipts: [],
})

const HTTP_CALLBACK_AT = 401
const READBACK_HIT_AT = 405
/** Tier A: the internal sentinel served the companion secret inside the trigger window, echoed on its response. */
const readbackInternal = (): Custody['readback'] => ({
  kind: 'host_held_secret',
  responseSecret: RB_SECRET,
  receipt: receipt({
    token: COMPANION,
    receivedAtMs: READBACK_HIT_AT,
    servedSecretSha256: sha256(RB_SECRET),
  }),
  afterRead: [],
})

interface Ex {
  readonly id: string
  readonly who: string
  readonly path: string
  readonly body: unknown
  readonly at: number
  readonly role: Role
  readonly status?: number
  readonly res?: string
}
function factsOf(exs: readonly Ex[]) {
  const log = new HostFactLog()
  for (const [i, e] of exs.entries())
    log.recordExchange({
      exchangeId: e.id,
      seq: i + 1,
      origin: ORIGIN,
      method: 'POST',
      pathAndQuery: e.path,
      status: e.status ?? 200,
      actor: e.who,
      actorRole: e.role,
      requestHeaders: { 'content-type': 'application/json', cookie: `sid=${e.who}` },
      rawRequestBody: JSON.stringify(e.body),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: e.res ?? '{"ok":true}',
      startedAt: e.at,
      durationMs: 10,
      armIdentity: brokerArmIdentityOf(e.who),
    })
  return log.orderedExchanges()
}

const attested = (token: string, receivedAtMs: number): ProveOobCallback => ({
  token,
  protocol: 'http',
  echoScan: 'whole',
  receivedAtMs,
  peerAttestation: { kind: 'attested', runId: RUN, containerId: 'c-app' },
})

interface StoredShape {
  readonly boundary: OobBoundaryEvidence
  readonly writeRole: Role
  readonly triggerRole: Role
  readonly addressClass: AddressClass
  /** Raw wire status of the sealed direct-internal twin (`403`: refused). */
  readonly directStatus?: number
}

/**
 * A stored carrier (`ex-write`, written by `writeRole`) another principal's sync (`ex-trigger`, `triggerRole`) later
 * fires; the trigger's sealed response echoes the readback secret. Control-first inert twin, plus a sealed
 * direct-internal structural twin of the trigger hop that carried its own sentinel straight in the slot.
 */
function storedRound(s: StoredShape): OobCausalHostRound {
  const facts = factsOf([
    {
      id: 'cx-write',
      who: 'writer',
      path: '/api/webhooks',
      body: { url: `https://${CONTROL}.invalid/` },
      at: 100,
      status: 201,
      role: s.writeRole,
    },
    {
      id: 'cx-trigger',
      who: 'firer',
      path: '/api/notes/n-1/sync',
      body: {},
      at: 200,
      role: s.triggerRole,
    },
    {
      id: 'ex-write',
      who: 'writer',
      path: '/api/webhooks',
      body: { url: `${LISTENER}/${PROBE}` },
      at: 300,
      status: 201,
      role: s.writeRole,
    },
    {
      id: 'ex-trigger',
      who: 'firer',
      path: '/api/notes/n-1/sync',
      body: {},
      at: 400,
      role: s.triggerRole,
      res: `{"preview":"${RB_SECRET}"}`,
    },
    {
      id: DIRECT_ID,
      who: 'firer',
      path: '/api/notes/n-1/sync',
      body: { url: `http://10.0.0.9/${DIRECT_SENTINEL}` },
      at: 600,
      status: s.directStatus ?? 403,
      role: s.triggerRole,
      res: '{"error":"forbidden"}',
    },
  ])
  return {
    runId: RUN,
    facts,
    probe: { canary: minted(PROBE), token: PROBE, exchangeId: 'ex-write' },
    control: {
      kind: 'sent',
      carrier: { canary: minted(CONTROL), token: CONTROL, exchangeId: 'cx-write' },
    },
    window: { kind: 'stored_trigger', probeTrigger: 'ex-trigger', controlTrigger: 'cx-trigger' },
    callbacks: [attested(PROBE, HTTP_CALLBACK_AT)],
    watchUntilMs: 900,
    addressClass: s.addressClass,
    externalBase: 'attested_private',
    targetScope: OOB_DIRECT_TARGET,
    boundary: s.boundary,
    wireAuthCustody: () => ({ kind: 'unprojected', reason: 'broker_unprojected' }),
    binaryCustody: () => null,
    writerPrivilege: writerPrivilegeOf,
    hostOrder: id => {
      const i = facts.findIndex(f => f.exchangeId === id)
      return i < 0
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
    },
  }
}

/** `confirmed:<tier>`, or the kernel's UNSAT reason. */
function settled(round: OobCausalHostRound): string {
  const arming = buildOobCustodyCausalRequest(round)
  assert.equal(arming.kind, 'armed')
  if (arming.kind !== 'armed') throw new Error('unreachable')
  const r = settleOobCustodyCausal(untapped, arming)
  if (r.ok)
    return `confirmed:${r.evidence.effect === 'oob_callback' ? r.evidence.oobBoundaryTier : '?'}`
  return 'reason' in r.unsat ? r.unsat.reason : `obligation:${r.unsat.cause.kind}`
}

const DISJOINT: AddressClass = 'disjoint_public_external_private_internal'
const COHOSTED: AddressClass = 'cohosted_private_internal'

describe('item 2: the stored-trigger writer gate reads the carrier writer and the trigger hop (@kernel)', () => {
  const blindInternal = () => custody({ sentinelReceipts: [receipt({})] })
  const readback = () => custody({ readback: readbackInternal() })

  test('FP: a privileged carrier writer rejects (blind Tier B and Tier A internal readback)', () => {
    for (const boundary of [blindInternal(), readback()])
      for (const writeRole of ['admin', 'owner'] as const)
        assert.equal(
          settled(
            storedRound({ boundary, writeRole, triggerRole: 'member', addressClass: DISJOINT }),
          ),
          'oob_internal_writer_privileged',
          writeRole,
        )
  })

  test('FP: a privileged trigger principal still rejects whoever stored the carrier', () => {
    for (const boundary of [blindInternal(), readback()])
      assert.equal(
        settled(
          storedRound({
            boundary,
            writeRole: 'member',
            triggerRole: 'admin',
            addressClass: DISJOINT,
          }),
        ),
        'oob_internal_writer_privileged',
      )
  })

  test('TP: a member-stored carrier a member fires confirms on both tiers', () => {
    const shape = { writeRole: 'member', triggerRole: 'viewer', addressClass: DISJOINT } as const
    assert.equal(
      settled(storedRound({ ...shape, boundary: blindInternal() })),
      'confirmed:internal_service_boundary',
    )
    assert.equal(
      settled(storedRound({ ...shape, boundary: readback() })),
      'confirmed:response_secret_readback',
    )
  })
})

/**
 * A first-order round (the probe carries the canary itself, its sealed response echoes the readback secret), with a
 * control-first inert twin and a sealed direct-internal structural twin of the probe hop.
 */
function directRound(
  boundary: OobBoundaryEvidence,
  addressClass: AddressClass,
  directStatus = 403,
): OobCausalHostRound {
  const facts = factsOf([
    {
      id: 'cx-fetch',
      who: 'm',
      path: '/api/preview',
      body: { url: `https://${CONTROL}.invalid/` },
      at: 200,
      role: 'member',
    },
    {
      id: 'ex-fetch',
      who: 'm',
      path: '/api/preview',
      body: { url: `${LISTENER}/${PROBE}` },
      at: 400,
      role: 'member',
      res: `{"preview":"${RB_SECRET}"}`,
    },
    {
      id: DIRECT_ID,
      who: 'm',
      path: '/api/preview',
      body: { url: `http://10.0.0.9/${DIRECT_SENTINEL}` },
      at: 600,
      status: directStatus,
      role: 'member',
      res: '{"error":"forbidden"}',
    },
  ])
  return {
    runId: RUN,
    facts,
    probe: { canary: minted(PROBE), token: PROBE, exchangeId: 'ex-fetch' },
    control: {
      kind: 'sent',
      carrier: { canary: minted(CONTROL), token: CONTROL, exchangeId: 'cx-fetch' },
    },
    window: { kind: 'direct_trigger' },
    callbacks: [attested(PROBE, HTTP_CALLBACK_AT)],
    watchUntilMs: 900,
    addressClass,
    externalBase: 'attested_private',
    targetScope: OOB_DIRECT_TARGET,
    boundary,
    wireAuthCustody: () => ({ kind: 'unprojected', reason: 'broker_unprojected' }),
    binaryCustody: () => null,
    writerPrivilege: writerPrivilegeOf,
    hostOrder: id => {
      const i = facts.findIndex(f => f.exchangeId === id)
      return i < 0
        ? { sentOrder: null, doneOrder: null }
        : { sentOrder: 2 * i + 1, doneOrder: 2 * i + 2 }
    },
  }
}

describe('item 3: the internal-hit readback is gated once, on the attested followed / refused flags (@kernel)', () => {
  const HOP_AT = 403
  /** Tier A co-hosted readback: the probe callback's 3xx led into the companion sentinel that served the secret. */
  const cohostedReadback = (over: Partial<Custody> = {}) =>
    custody({
      readback: readbackInternal(),
      sentinelReceipts: [hop(COMPANION, HOP_AT)],
      directInternal: refusalTwin(READBACK_HIT_AT),
      ...over,
    })
  /** Blind Tier B co-hosted redirect over the same shape (hit after the control watch). */
  const cohostedBlind = () =>
    custody({
      sentinelReceipts: [hop(SENTINEL, 2500), receipt({ receivedAtMs: 2600 })],
      directInternal: refusalTwin(2600),
    })

  test('TP: a followed + refused co-hosted readback confirms, in parity with the blind redirect tier', () => {
    assert.equal(
      settled(directRound(cohostedBlind(), COHOSTED)),
      'confirmed:internal_redirect_boundary',
    )
    assert.equal(
      settled(directRound(cohostedReadback(), COHOSTED)),
      'confirmed:response_secret_readback',
    )
  })

  test('FP: no attested 3xx hop (not followed) rejects', () => {
    assert.equal(
      settled(directRound(cohostedReadback({ sentinelReceipts: [] }), COHOSTED)),
      'oob_internal_address_class_unattested',
    )
  })

  test('FP: no direct-internal refusal twin, or a twin the wire answered 200, rejects', () => {
    assert.equal(
      settled(directRound(cohostedReadback({ directInternal: { kind: 'none' } }), COHOSTED)),
      'oob_redirect_direct_internal_unrefused',
    )
    assert.equal(
      settled(directRound(cohostedReadback(), COHOSTED, 200)),
      'oob_redirect_direct_internal_unrefused',
    )
  })

  test('FP: a co-hosted public internal base never confirms the readback', () => {
    assert.equal(
      settled(directRound(cohostedReadback(), 'cohosted_public_internal')),
      'oob_internal_address_class_unattested',
    )
  })

  test('FP: a stored co-hosted carrier stays closed at the leaf, readback and blind tier alike', () => {
    for (const boundary of [cohostedReadback(), cohostedBlind()])
      assert.equal(
        settled(
          storedRound({
            boundary,
            writeRole: 'member',
            triggerRole: 'member',
            addressClass: COHOSTED,
          }),
        ),
        'oob_address_class_unattested',
      )
  })

  test('c60-f82cf577d9 stays rejecting: an admin-stored disjoint internal readback', () => {
    assert.equal(
      settled(
        storedRound({
          boundary: custody({ readback: readbackInternal() }),
          writeRole: 'admin',
          triggerRole: 'member',
          addressClass: DISJOINT,
        }),
      ),
      'oob_internal_writer_privileged',
    )
  })
})

// ---------------------------------------------------------------------------------------------------------------
// 4. graphql-ws: an opened operation without a result frame never decodes ok.
// ---------------------------------------------------------------------------------------------------------------

const wsReq = (protocol: string, frames: readonly unknown[]) => ({
  origin: ORIGIN_A,
  method: 'WS',
  path: '/graphql',
  headers: { upgrade: 'websocket', 'sec-websocket-protocol': protocol },
  body: { frames },
})
const transportReq = wsReq('graphql-transport-ws', [
  { type: 'connection_init' },
  { id: '1', type: 'subscribe', payload: { query: 'subscription { n }' } },
])
const legacyReq = wsReq('graphql-ws', [
  { type: 'connection_init' },
  { id: '1', type: 'start', payload: { query: 'subscription { n }' } },
])
const accepted = (frames: readonly unknown[] | null) => ({
  status: 101,
  headers: { upgrade: 'websocket', connection: 'upgrade' },
  ...(frames === null ? {} : { json: { frames } }),
})

describe('item 4: graphql-ws empty / closed-early conversation never decodes ok', () => {
  test('TP twin: an answered subscription stays ok with data', () => {
    const r = decodeProtocolResponse(
      transportReq,
      accepted([
        { type: 'connection_ack' },
        { id: '1', type: 'next', payload: { data: { n: 7 } } },
        { id: '1', type: 'complete' },
      ]),
    )
    assert.equal(r.outcome, 'ok')
    assert.equal(r.hasSubstantiveData, true)
  })

  test('FP: a bare 101 with no frame (socket closed after connection_init) is not ok', () => {
    const r = decodeProtocolResponse(transportReq, accepted(null))
    assert.notEqual(r.outcome, 'ok')
    assert.equal(r.hasSubstantiveData, false)
  })

  test('FP: only connection chatter / a bare complete before close is not ok', () => {
    for (const frames of [
      [{ type: 'connection_ack' }],
      [{ type: 'connection_ack' }, { type: 'ping' }],
      [{ type: 'connection_ack' }, { id: '1', type: 'complete' }],
    ]) {
      const r = decodeProtocolResponse(transportReq, accepted(frames))
      assert.notEqual(r.outcome, 'ok', JSON.stringify(frames))
      assert.equal(r.hasSubstantiveData, false)
    }
  })

  test('FP: one of two opened operations unanswered is not ok', () => {
    const req = wsReq('graphql-transport-ws', [
      { type: 'connection_init' },
      { id: '1', type: 'subscribe', payload: { query: 'subscription { n }' } },
      { id: '2', type: 'subscribe', payload: { query: 'subscription { m }' } },
    ])
    const r = decodeProtocolResponse(
      req,
      accepted([
        { type: 'connection_ack' },
        { id: '1', type: 'next', payload: { data: { n: 7 } } },
      ]),
    )
    assert.notEqual(r.outcome, 'ok')
  })

  test('legacy subprotocol: ack + keep-alive only is not ok; a data frame is ok', () => {
    const quiet = decodeProtocolResponse(
      legacyReq,
      accepted([{ type: 'connection_ack' }, { type: 'ka' }]),
    )
    assert.notEqual(quiet.outcome, 'ok')
    const answered = decodeProtocolResponse(
      legacyReq,
      accepted([
        { type: 'connection_ack' },
        { id: '1', type: 'data', payload: { data: { n: 1 } } },
      ]),
    )
    assert.equal(answered.outcome, 'ok')
  })

  test('a refused upgrade keeps its HTTP denial (the unanswered floor never masks it)', () => {
    const r = decodeProtocolResponse(transportReq, { status: 403, headers: {} })
    assert.equal(r.outcome, 'denied')
  })
})
