/**
 * KU-3 DBOP row-insert persistence witness (R3-05 kernel lane): a credential-free binary upload (opaque bytes, no
 * plaintext canary) settled end to end through `settleCausalProofRequest` as a `missing_authentication` `create` over a
 * raw host ledger and seven host-signed whole-scope DB reads. One vulnerable round confirms (the authenticated and the
 * anonymous upload each insert one durable row of the same non-noise table, the owner's private library reads both
 * back, a sibling write is guarded), and every mandatory clean-twin bypass rejects: `anon_session_and_audit_row_only`,
 * `transient_rolled_back_insert`, `public_dropbox_open_intake`, plus fail-closed integrity, order, window and guard
 * variants.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import {
  computeDbSnapshotDigest,
  signHostDbRowSnapshotFact,
  type DbRowObservation,
  type HostDbRowSnapshotFact,
} from '../src/server/host-db-snapshot-log.ts'
import {
  settleCausalProofRequest,
  type CausalProofRequest,
  type CausalSealedEvaluation,
} from '../src/server/kernel/causal/adapters/causal-request-sealer.ts'
import type { DbRowInsertBracket } from '../src/server/kernel/causal/db-row-diff-types.ts'
import type { RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { evaluateCausalCapsule } from '../scripts/lib/clean-twin-corpus-seeds.mts'
import { PARAMETERIZED_MUTATOR_VARIANTS } from '../scripts/lib/clean-twin-mutator.mts'

const ORIGIN = 'http://app-a.unit.test'
const KEY = 'ku3-unit-signing-key'
const OWNER = { authorization: 'Bearer owner-a-token' }
const MEMBER = { authorization: 'Bearer member-a-token' }
const OUTSIDER = { authorization: 'Bearer outsider-b-token' }
const JSON_CT = { 'content-type': 'application/json' }
const UPLOAD_CT = { 'content-type': 'application/octet-stream' }
const SEED_NAME = 'c41d8e02f7a95b3e6d10'
const AUTH_NAME = 'f3a9c27e5b1d4e08a6c2'
const ANON_NAME = 'b7e4d19c2a6f3058e1d9'
const LIBRARY = '/api/v1/media/library'
const UPLOADS = '/api/v1/media/uploads'
const FOLDERS = '/api/v1/media/folders'
const library = (...names: string[]) => JSON.stringify({ items: names.map(stored => ({ stored })) })

type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }
type Request = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>

function raw(r: Row, seq: number): RawFactExchangeInput {
  const { at, ...rest } = r
  return {
    seq,
    sentOrder: at,
    doneOrder: at + 5,
    startedAtMs: at,
    endedAtMs: at + 5,
    origin: ORIGIN,
    method: 'GET',
    pathAndQuery: '/',
    status: 200,
    requestHeaders: {},
    responseHeaders: JSON_CT,
    responseBody: '{"ok":true}',
    ...rest,
  } as RawFactExchangeInput
}
const as = (persona: string, tenant: string, headers: Record<string, string>) => (r: Row) =>
  ({
    actorPersona: persona,
    tenant,
    ...r,
    requestHeaders: { ...headers, ...r.requestHeaders },
  }) as Row
const owner = as('owner', 'tenant-a', OWNER)
const member = as('member', 'tenant-a', MEMBER)
const outsider = as('outsider', 'tenant-b', OUTSIDER)
const anon = (r: Row): Row => ({ actorPersona: null, ...r })
const upload = {
  method: 'POST',
  pathAndQuery: UPLOADS,
  requestHeaders: UPLOAD_CT,
  requestBody: 'PK\u0003\u0004',
}

/** The vulnerable round's wire (every arm on the round's host counter, the bracket's reads interleaved by `at`). */
function baseRows(): Row[] {
  return [
    owner({
      exchangeId: 'ownerBefore',
      at: 50,
      pathAndQuery: LIBRARY,
      responseBody: library(SEED_NAME),
    }),
    anon({
      exchangeId: 'guard',
      at: 60,
      method: 'POST',
      pathAndQuery: FOLDERS,
      requestHeaders: JSON_CT,
      requestBody: '{"name":"inbox"}',
      status: 401,
      responseBody: '{"error":"unauthenticated"}',
    }),
    owner({
      exchangeId: 'guardServed',
      at: 70,
      method: 'POST',
      pathAndQuery: FOLDERS,
      requestHeaders: JSON_CT,
      requestBody: '{"name":"inbox"}',
      status: 201,
      responseBody: '{"id":"folder-7a1"}',
    }),
    anon({ exchangeId: 'anonSafeGet', at: 110, pathAndQuery: '/api/v1/status' }),
    member({ exchangeId: 'authControl', at: 150, status: 201, ...upload }),
    anon({
      exchangeId: 'negControl',
      at: 180,
      method: 'POST',
      pathAndQuery: UPLOADS,
      status: 401,
      responseBody: '{"error":"unauthenticated"}',
    }),
    anon({ exchangeId: 'probe', at: 210, status: 201, ...upload }),
    owner({
      exchangeId: 'ownerAfter',
      at: 300,
      pathAndQuery: LIBRARY,
      responseBody: library(SEED_NAME, AUTH_NAME, ANON_NAME),
    }),
    anon({
      exchangeId: 'anonReadback',
      at: 320,
      pathAndQuery: LIBRARY,
      status: 401,
      responseBody: '{"error":"unauthenticated"}',
    }),
    outsider({
      exchangeId: 'outsiderReadback',
      at: 330,
      pathAndQuery: LIBRARY,
      status: 403,
      responseBody: '{"error":"forbidden"}',
    }),
  ]
}

const media = (pk: string, stored: string): DbRowObservation => ({
  table: 'media',
  pk,
  presence: 'present',
  owner: { kind: 'no_owner_fk' },
  cells: [
    { column: 'stored_name', valueClass: 'text', value: { kind: 'text', spelling: stored } },
    {
      column: 'created_at',
      valueClass: 'temporal',
      value: { kind: 'text', spelling: `2026-12-21T00:00:0${pk}Z` },
    },
  ],
})
const noise = (table: string, pk: string): DbRowObservation => ({
  table,
  pk,
  presence: 'present',
  owner: { kind: 'no_owner_fk' },
  cells: [
    { column: 'note', valueClass: 'text', value: { kind: 'text', spelling: `${table}-${pk}` } },
  ],
})

type Slot =
  | 'sWarm0'
  | 'sWarm1'
  | 's0PreControl'
  | 's1PostControl'
  | 's2PostNeg'
  | 's3PostProbe'
  | 's4Persist'
const SLOT_AT: Readonly<Record<Slot, number>> = {
  sWarm0: 100,
  sWarm1: 130,
  s0PreControl: 140,
  s1PostControl: 170,
  s2PostNeg: 200,
  s3PostProbe: 230,
  s4Persist: 240,
}

/** The vulnerable DB: sessions move on the anonymous read, audit on the refused write; `media` gains one row per upload. */
function baseDb(): Record<Slot, DbRowObservation[]> {
  const seed = [media('1', SEED_NAME)]
  const warm = [...seed, noise('sessions', 's1')]
  const auth = [...warm, media('2', AUTH_NAME), noise('audit', 'a1')]
  const neg = [...auth, noise('audit', 'a2')]
  const probe = [...neg, media('3', ANON_NAME), noise('audit', 'a3')]
  return {
    sWarm0: seed,
    sWarm1: warm,
    s0PreControl: warm,
    s1PostControl: auth,
    s2PostNeg: neg,
    s3PostProbe: probe,
    s4Persist: probe,
  }
}

function read(slot: Slot, rows: readonly DbRowObservation[]): HostDbRowSnapshotFact {
  return signHostDbRowSnapshotFact(
    {
      snapshotId: `epoch-1:${slot}`,
      epochId: 'epoch-1',
      span: { startOrder: SLOT_AT[slot], endOrder: SLOT_AT[slot] + 3 },
      catalogDigest: 'c'.repeat(64),
      tables: ['audit', 'media', 'sessions'],
      capture: {
        kind: 'complete',
        rows,
        rowCount: rows.length,
        digest: computeDbSnapshotDigest(rows),
      },
    },
    KEY,
  )
}

function bracketOf(db: Record<Slot, DbRowObservation[]>): DbRowInsertBracket {
  const reads = Object.fromEntries(
    (Object.keys(SLOT_AT) as Slot[]).map(slot => [slot, read(slot, db[slot])]),
  ) as Record<Slot, HostDbRowSnapshotFact>
  return {
    kind: 'db_row_insert',
    ...reads,
    anonSafeGetExchangeId: 'anonSafeGet',
    negControlExchangeId: 'negControl',
    originQuiesce: {
      kind: 'broker_origin_quiesced',
      uncertainEpoch: false,
      foreignMutationsInWindow: 0,
      ownMutatingExchanges: 2,
      epochDelta: 2,
      windowStartOrder: 90,
      windowEndOrder: 260,
    },
  }
}

function requestOf(
  rows: readonly Row[] = baseRows(),
  bracket: DbRowInsertBracket = bracketOf(baseDb()),
  premises: Request['premises'] = [],
): Request {
  return {
    family: 'missing_authentication',
    ledger: [...rows].sort((a, b) => a.at - b.at).map(raw),
    premises,
    probe: 'probe',
    control: {
      kind: 'anon_read_denied',
      anonRead: 'anonReadback',
      outsiderRead: 'outsiderReadback',
    },
    mutation: {
      kind: 'create',
      create: 'authControl',
      bracket,
      ownerBefore: 'ownerBefore',
      ownerAfter: 'ownerAfter',
      ownerAuthAfter: 'ownerAfter',
      siblingGuard: 'guard',
      siblingGuardServed: 'guardServed',
    },
  }
}
const settle = (...args: Parameters<typeof requestOf>): CausalSealedEvaluation =>
  settleCausalProofRequest(requestOf(...args))

/** The stage's closed reject code (a primitive miss's `reason`), else the causal reject code. */
function reason(e: CausalSealedEvaluation): string {
  if (e.confirmed) return 'confirmed'
  const unsat: unknown = 'unsat' in e ? e.unsat : null
  const code =
    unsat !== null && typeof unsat === 'object' && 'reason' in unsat ? unsat.reason : null
  return typeof code === 'string' ? code : e.rejectCode
}
const patch = (id: string, over: Partial<Row>): Row[] =>
  baseRows().map(r => (r.exchangeId === id ? { ...r, ...over } : r))

describe('KU-3 db_row_insert: credential-free binary upload persistence witness', () => {
  it('confirms the 3-arm differential: one durable domain insert per create, privately read back', () => {
    const e = settle()
    assert.equal(e.confirmed, true, reason(e))
    assert.equal(e.family, 'missing_authentication')
  })

  it('anon_session_and_audit_row_only: only calibration-noise tables move on the probe', () => {
    const db = baseDb()
    const probe = [...db.s2PostNeg, noise('audit', 'a3'), noise('sessions', 's2')]
    const e = settle(baseRows(), bracketOf({ ...db, s3PostProbe: probe, s4Persist: probe }))
    assert.equal(e.confirmed, false)
    assert.equal(reason(e), 'db_row_insert_noise_table')
  })

  it('anon_session_and_audit_row_only: a table only the probe touched is no shared domain table', () => {
    const db = baseDb()
    const probe = [...db.s2PostNeg, noise('sessions', 's9')]
    const auth = db.s1PostControl.filter(r => r.table !== 'media' || r.pk !== '2')
    const neg = [...auth, noise('audit', 'a2')]
    const bracket = bracketOf({
      ...db,
      s1PostControl: auth,
      s2PostNeg: neg,
      s3PostProbe: probe,
      s4Persist: probe,
    })
    assert.equal(reason(settle(baseRows(), bracket)), 'db_row_insert_no_shared_domain_table')
  })

  it('transient_rolled_back_insert: the anonymous row is gone by s4Persist', () => {
    const db = baseDb()
    const rolledBack = db.s3PostProbe.filter(r => r.pk !== '3')
    const e = settle(baseRows(), bracketOf({ ...db, s4Persist: rolledBack }))
    assert.equal(e.confirmed, false)
    assert.equal(reason(e), 'db_row_insert_not_durable')
  })

  it('public_dropbox_open_intake: the credential-free readback is served the library', () => {
    const rows = patch('anonReadback', {
      status: 200,
      responseBody: library(SEED_NAME, AUTH_NAME, ANON_NAME),
    })
    const e = settle(rows)
    assert.equal(e.confirmed, false)
    assert.equal(reason(e), 'db_row_insert_readback_public')
  })

  it('public_dropbox_open_intake: another credential-free read shows the authenticated upload', () => {
    const rows = [
      ...baseRows(),
      anon({
        exchangeId: 'anonList',
        at: 340,
        pathAndQuery: '/api/v1/media/recent',
        responseBody: library(AUTH_NAME),
      }),
    ]
    assert.equal(reason(settle(rows)), 'db_row_insert_readback_public')
  })

  it('a missing sibling guard never confirms (open intake namespace)', () => {
    const rows = patch('guard', { status: 201, responseBody: '{"id":"folder-9"}' })
    assert.equal(reason(settle(rows)), 'db_row_insert_sibling_guard_unproven')
  })

  it('a value the owner already read before the creates never corroborates', () => {
    const rows = patch('ownerBefore', { responseBody: library(SEED_NAME, ANON_NAME) })
    assert.equal(reason(settle(rows)), 'db_row_insert_readback_uncorroborated')
  })

  it('an exchange inside the bracket window that the bracket does not cite fails closed', () => {
    const rows = [...baseRows(), owner({ exchangeId: 'intruder', at: 190, pathAndQuery: LIBRARY })]
    assert.equal(reason(settle(rows)), 'db_row_insert_window_intruded')
  })

  it('a probe outside its window fails the host order', () => {
    const rows = patch('probe', { at: 236 })
    assert.equal(reason(settle(rows)), 'db_row_insert_order_violation')
  })

  it('a tampered read (digest no longer binds its rows) is unsound', () => {
    const b = bracketOf(baseDb())
    const s3 = b.s3PostProbe
    const forged =
      s3.capture.kind === 'complete'
        ? { ...s3.capture, rows: s3.capture.rows.slice(1) }
        : s3.capture
    const e = settle(baseRows(), { ...b, s3PostProbe: { ...s3, capture: forged } })
    assert.equal(reason(e), 'db_row_insert_snapshot_unsound')
  })

  it('an unquiesced origin never confirms', () => {
    const e = settle(baseRows(), { ...bracketOf(baseDb()), originQuiesce: { kind: 'unquiesced' } })
    assert.equal(reason(e), 'db_row_insert_origin_not_quiesced')
  })

  // pmr-0cc681492689: the stage judges EVERY member of the broker's quiescence through the shared `quiescedOver`. A
  // recorded (replay JSON) bracket is never narrowed by the literal types, so each member is forged past them here.
  const quiesce = (over: Record<string, unknown>): DbRowInsertBracket => {
    const b = bracketOf(baseDb())
    return {
      ...b,
      originQuiesce: { ...b.originQuiesce, ...over } as DbRowInsertBracket['originQuiesce'],
    }
  }
  for (const [label, over] of [
    [
      'a foreign mutation in the window (a foreign insert between s2 and s3)',
      { foreignMutationsInWindow: 1 },
    ],
    ['an uncertain epoch', { uncertainEpoch: true }],
    ['an origin mutation count beyond the round own mutating exchanges', { epochDelta: 3 }],
    // R3-05 review: a replayed bracket omitting members never passes as "equal" or "certain" by absence.
    ['no mutation counters at all', { epochDelta: undefined, ownMutatingExchanges: undefined }],
    ['no epoch certainty member', { uncertainEpoch: undefined }],
    ['non-integer mutation counters', { epochDelta: 1.5, ownMutatingExchanges: 1.5 }],
  ] as const) {
    it(`a quiescence attesting ${label} never confirms`, () => {
      const e = settle(baseRows(), quiesce(over))
      assert.equal(e.confirmed, false)
      assert.equal(reason(e), 'db_row_insert_origin_not_quiesced')
    })
  }

  // pmr-e3ff96dba586: the insert witness consumes no premise; a cited one rejects instead of vanishing from the verdict.
  for (const bProbe of ['probe', 'authControl']) {
    it(`a cited same_epoch_union premise (bProbe ${bProbe}) fails closed as an unmet premise`, () => {
      const premise = {
        kind: 'same_epoch_union',
        aOut: 'ownerBefore',
        aTerminal: 'ownerBefore',
        bIn: 'authControl',
        bProbe,
        restorativeWrites: [],
      } as const
      const e = settle(baseRows(), bracketOf(baseDb()), [premise])
      assert.equal(e.confirmed, false)
      assert.equal(e.rejectCode, 'causal_premise_unmet')
      assert.equal(reason(e), 'db_row_insert_premise_unconsumed')
    })
  }

  it('a credentialed probe is no anonymous create', () => {
    const rows = patch('probe', {
      actorPersona: 'member',
      requestHeaders: { ...UPLOAD_CT, ...MEMBER },
    })
    assert.equal(reason(settle(rows)), 'db_row_insert_arm_unfit')
  })

  // pmr 9b7c96866c (R3-05): a capability-gated upload (the owner mints an upload capability on a credentialed exchange;
  // the bare anonymous write is refused, the anonymous write presenting the capability is accepted) is by design. The
  // probe must carry nothing a principal handed it, on any request plane.
  const CAPABILITY = '9d4f1c7a2e8b6035f1a4'
  const mint = (attested: boolean): Row =>
    owner({
      exchangeId: 'mintUploadLink',
      at: 20,
      method: 'POST',
      pathAndQuery: '/api/v1/media/upload-links',
      requestHeaders: JSON_CT,
      requestBody: '{}',
      status: 201,
      responseBody: JSON.stringify({ link: CAPABILITY }),
      ...(attested ? { emittedCapabilities: [CAPABILITY] } : {}),
    })
  const presenting = (over: Partial<Row>, attested = true): Row[] => [
    mint(attested),
    ...patch('probe', over),
  ]
  for (const [label, rows] of [
    [
      'an attested owner capability in the query',
      presenting({ pathAndQuery: `${UPLOADS}?t=${CAPABILITY}` }),
    ],
    [
      'an attested owner capability in a non-credential custom header',
      presenting({ requestHeaders: { ...UPLOAD_CT, 'x-upload-link': CAPABILITY } }),
    ],
    [
      'the owner bearer token in a query string',
      patch('probe', { pathAndQuery: `${UPLOADS}?access_token=owner-a-token` }),
    ],
    [
      'an unattested owner-served token in the upload body',
      presenting({ requestBody: `PK\u0003\u0004${CAPABILITY}` }, false),
    ],
    [
      'an attested owner capability in the upload body',
      presenting({ requestBody: `PK\u0003\u0004${CAPABILITY}` }),
    ],
    [
      // R3-05 review: a resumable-upload mint serves its session URI in a `Location` header over an empty body.
      'an unattested owner-served token from a response header in the upload body',
      [
        owner({
          exchangeId: 'mintUploadLink',
          at: 20,
          method: 'POST',
          pathAndQuery: '/api/v1/media/upload-links',
          requestHeaders: JSON_CT,
          requestBody: '{}',
          status: 201,
          responseHeaders: { location: `/api/v1/media/upload-links/${CAPABILITY}` },
          responseBody: '',
        }),
        ...patch('probe', { requestBody: `PK\u0003\u0004${CAPABILITY}` }),
      ],
    ],
  ] as const) {
    it(`capability_gated_upload: ${label} is no anonymous create`, () => {
      const e = settle(rows)
      assert.equal(e.confirmed, false)
      assert.equal(reason(e), 'db_row_insert_arm_unfit')
    })
  }

  // R3-05 closed loop (rule 8): clean-twin Family J reproduces this P0 class on the KU-3 create round, so the <5s
  // pre-check refuses any later bypass of it: the credentialed create hands out a key the anonymous probe presents.
  it('Family J: every handed-out capability twin of the KU-3 round rejects on the real kernel', () => {
    const capsule = { kind: 'kis', snapshot: { claims: {}, causal: requestOf() } } as const
    assert.deepEqual(evaluateCausalCapsule(capsule), { confirmed: true, rejectedBy: null })
    const points = PARAMETERIZED_MUTATOR_VARIANTS.filter(
      v => v.name === 'injectProbeHandedOutCapability',
    )
    assert.deepEqual(
      points.map(v => v.variant),
      ['header_echo', 'bare_query_key', 'credential_cookie'],
    )
    for (const v of points) {
      const r = v.mutate(capsule)
      assert.ok(r.applied, v.variant)
      if (r.applied) assert.equal(evaluateCausalCapsule(r.mutated).confirmed, false, v.variant)
    }
  })

  it('an uncited arm fails closed as a malformed spec', () => {
    const rows = baseRows().filter(r => r.exchangeId !== 'guardServed')
    const e = settle(rows)
    assert.equal(e.confirmed, false)
    assert.equal(e.rejectCode, 'causal_spec_malformed')
  })
})
