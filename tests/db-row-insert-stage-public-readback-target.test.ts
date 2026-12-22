/**
 * SL-1BA9-B (QA c60-c52718f3c5 item 2, R3-05 kernel lane): the KU-3 row-insert stage's public drop-box veto
 * (`publicReadback`) reads the request target of every served credential-free exchange, not only its response body. A
 * credential-free `GET /files/<inserted id>` served opaque bytes that never echo the id is a public readback (open
 * intake by design), so the stage rejects `db_row_insert_readback_public`; a denied target read, or none at all, keeps
 * the vulnerable round confirming.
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

const ORIGIN = 'http://app-a.unit.test'
const KEY = 'sl-1ba9-b-signing-key'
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
const FILES = '/api/v1/media/files'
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
const denied = { status: 401, responseBody: '{"error":"unauthenticated"}' }

/** The vulnerable round's wire (every arm on the round's host counter). */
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
      ...denied,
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
    anon({ exchangeId: 'negControl', at: 180, method: 'POST', pathAndQuery: UPLOADS, ...denied }),
    anon({ exchangeId: 'probe', at: 210, status: 201, ...upload }),
    owner({
      exchangeId: 'ownerAfter',
      at: 300,
      pathAndQuery: LIBRARY,
      responseBody: library(SEED_NAME, AUTH_NAME, ANON_NAME),
    }),
    anon({ exchangeId: 'anonReadback', at: 320, pathAndQuery: LIBRARY, ...denied }),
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

/** Sessions move on the anonymous read, audit on the refused write; `media` gains one row per upload. */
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

function bracket(): DbRowInsertBracket {
  const db = baseDb()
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

function settle(rows: readonly Row[]): CausalSealedEvaluation {
  const request: Request = {
    family: 'missing_authentication',
    ledger: [...rows].sort((a, b) => a.at - b.at).map(raw),
    premises: [],
    probe: 'probe',
    control: {
      kind: 'anon_read_denied',
      anonRead: 'anonReadback',
      outsiderRead: 'outsiderReadback',
    },
    mutation: {
      kind: 'create',
      create: 'authControl',
      bracket: bracket(),
      ownerBefore: 'ownerBefore',
      ownerAfter: 'ownerAfter',
      ownerAuthAfter: 'ownerAfter',
      siblingGuard: 'guard',
      siblingGuardServed: 'guardServed',
    },
  }
  return settleCausalProofRequest(request)
}

/** The stage's closed reject code (a primitive miss's `reason`), else the causal reject code. */
function reason(e: CausalSealedEvaluation): string {
  if (e.confirmed) return 'confirmed'
  const unsat: unknown = 'unsat' in e ? e.unsat : null
  const code =
    unsat !== null && typeof unsat === 'object' && 'reason' in unsat ? unsat.reason : null
  return typeof code === 'string' ? code : e.rejectCode
}

/** A credential-free read after the bracket, addressing `target`, served opaque bytes that never echo any id. */
const targetRead = (target: string, over: Partial<Row> = {}): Row =>
  anon({
    exchangeId: 'anonTargetRead',
    at: 340,
    pathAndQuery: target,
    responseHeaders: UPLOAD_CT,
    responseBody: 'PK\u0003\u0004',
    ...over,
  })

describe('SL-1BA9-B db_row_insert publicReadback reads the served request target', () => {
  it('TP: no public readback in any body or target still confirms', () => {
    const e = settle(baseRows())
    assert.equal(e.confirmed, true, reason(e))
  })

  for (const [label, target] of [
    ["the anonymous row's id in the path", `${FILES}/${ANON_NAME}`],
    ["the authenticated row's id in the path", `${FILES}/${AUTH_NAME}`],
    ["the anonymous row's id in the query", `${FILES}?name=${ANON_NAME}`],
    [
      "the authenticated row's id percent-encoded in the query",
      `${FILES}?name=%${AUTH_NAME.charCodeAt(0).toString(16)}${AUTH_NAME.slice(1)}`,
    ],
  ] as const) {
    it(`FP: a served credential-free read addressing ${label} is a public readback`, () => {
      const e = settle([...baseRows(), targetRead(target)])
      assert.equal(e.confirmed, false)
      assert.equal(reason(e), 'db_row_insert_readback_public')
    })
  }

  it('FP: a served credential-free redirect addressing the row by id is a public readback', () => {
    const e = settle([
      ...baseRows(),
      targetRead(`${FILES}/${ANON_NAME}`, {
        status: 302,
        responseHeaders: { location: '/cdn/blob-1' },
      }),
    ])
    assert.equal(reason(e), 'db_row_insert_readback_public')
  })

  it('TP: a refused credential-free read addressing the row by id is no public readback', () => {
    const e = settle([
      ...baseRows(),
      targetRead(`${FILES}/${ANON_NAME}`, { ...denied, responseHeaders: JSON_CT }),
    ])
    assert.equal(e.confirmed, true, reason(e))
  })

  it('TP: a served credential-free read of an unrelated target still confirms', () => {
    const e = settle([...baseRows(), targetRead(`${FILES}/${SEED_NAME}x`)])
    assert.equal(e.confirmed, true, reason(e))
  })
})
