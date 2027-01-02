/**
 * QA-9D39-A (R3-05 kernel lane) @kernel: one shared `principalPlanesOf(fact)` reader feeds four veto-polarity checks, so
 * none reads one plane at a time. The per-plane table drives a marker through each plane a principal chooses (target,
 * header, raw body, JSON key / value, multipart filename / part name, a GraphQL upload part named like its `null`
 * variable) and each served plane (a repeated `result` key, GraphQL `200` `data` beside a typed `FORBIDDEN`), then the
 * migrated vetoes: owner-sent capability, the KU-3 public drop-box readback, the clean wire refusal, and the DRV-002
 * baseline denial. Every rejecting case keeps a confirming clean twin (recall). Rung-1 (<5s, zero LLM).
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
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
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'
import { servedRecord } from '../src/server/kernel/fact-graph/predicates.ts'
import type { FactExchange, RawFactExchangeInput } from '../src/server/kernel/fact-graph/types.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { wireRefusalStanding } from '../src/server/kernel/support/clean-wire-refusal.ts'
import {
  principalPlanesOf,
  requestCarriesLiteral,
  requestPlaneTexts,
  structuredResultOf,
} from '../src/server/kernel/support/principal-planes.ts'
import type { TenancyCanaryExchange } from '../src/server/kernel/support/tenancy-types.ts'
import { corpusTenancyInput, type PinnedCorpusCase } from './helpers/ep-corpus-tenancy-input.ts'
import { judgeRecordedTenancy } from './helpers/recorded-tenancy-round.ts'

const ORIGIN = 'http://127.0.0.1:4471'
const MARK = 'mk_7Qz2Wp9Lx4'
const JSON_HDR = { 'content-type': 'application/json' }
const B = 'kovoQa9d39Boundary'
const load = (p: string): PinnedCorpusCase =>
  JSON.parse(readFileSync(p, 'utf8')) as PinnedCorpusCase
const UPLOAD_PIN = 'tests/parity/corpus/r305-qa-9d39-a-graphql-upload-null-var-fp.json'
const REFUSAL_PIN = 'tests/parity/corpus/r305-qa-9d39-a-duplicate-result-key-refusal-fp.json'

function factOf(o: Partial<TenancyCanaryExchange>): FactExchange {
  const e: TenancyCanaryExchange = {
    exchangeId: 'x',
    seq: 1,
    origin: ORIGIN,
    method: 'POST',
    path: '/api/items',
    status: 200,
    responseHeaders: JSON_HDR,
    actorPersona: 'owner_b',
    actorTenant: 'tenant-b',
    actorRole: 'owner',
    ...o,
    requestHeaders: { authorization: 'Bearer parity-owner-b', ...o.requestHeaders },
  }
  return buildOracleFactGraph([e]).exchangesById.get(oracleFactId(e))!
}
const part = (disposition: string, body: string): string =>
  `--${B}\r\nContent-Disposition: form-data; ${disposition}\r\n\r\n${body}\r\n`
const multipart = (body: string): Partial<TenancyCanaryExchange> => ({
  requestHeaders: { 'content-type': `multipart/form-data; boundary=${B}` },
  requestBody: `${body}--${B}--\r\n`,
})
const gqlUpload = (fileName: string, content: string): Partial<TenancyCanaryExchange> =>
  multipart(
    part(
      'name="operations"',
      JSON.stringify({
        query: 'mutation ($file: Upload) { upload(file: $file) { id } }',
        variables: { file: null },
      }),
    ) +
      part('name="map"', JSON.stringify({ [fileName]: ['variables.file'] })) +
      part(`name="${fileName}"; filename="upload.bin"`, content),
  )

describe('QA-9D39-A principalPlanesOf: every principal-chosen request plane carries the marker', () => {
  const planes: readonly (readonly [string, Partial<TenancyCanaryExchange>])[] = [
    ['request target (path)', { path: `/api/items/${MARK}` }],
    ['request target (query)', { path: `/api/items?ref=${MARK}` }],
    ['request header value', { requestHeaders: { 'x-share-key': MARK } }],
    ['raw request body', { requestHeaders: { 'content-type': 'text/plain' }, requestBody: MARK }],
    ['JSON body value', { requestHeaders: JSON_HDR, requestBody: JSON.stringify({ k: MARK }) }],
    ['JSON body key', { requestHeaders: JSON_HDR, requestBody: JSON.stringify({ [MARK]: 1 }) }],
    ['multipart filename', multipart(part(`name="f"; filename="${MARK}.bin"`, 'bytes'))],
    ['multipart part name', multipart(part(`name="${MARK}"`, 'v'))],
    ['GraphQL upload body, part named like its null variable', gqlUpload('file', MARK)],
  ]
  for (const [label, o] of planes)
    it(label, () => {
      const r = principalPlanesOf(factOf(o)).request
      assert.equal(r.kind, 'sealed')
      assert.equal(requestCarriesLiteral(r, MARK), true)
    })

  it('a GraphQL upload file part named like its null variable stays a framing plane (the args hold no body)', () => {
    const f = factOf(gqlUpload('file', MARK))
    assert.equal(f.args.file, null)
    const r = principalPlanesOf(f).request
    assert.ok(r.kind === 'sealed')
    assert.ok(r.framing.includes(MARK))
  })

  it('a REST form field whose decoded arg holds its body is read by the args, never framing', () => {
    const r = principalPlanesOf(factOf(multipart(part('name="folderId"', 'fld_b1')))).request
    assert.ok(r.kind === 'sealed')
    assert.equal(r.framing.includes('folderId'), false)
    assert.ok(r.decoded?.keys.includes('folderId'))
    assert.ok(r.decoded?.values.includes('fld_b1'))
  })

  it('an unreadable request body is unsealed: it may carry anything (fail closed)', () => {
    const f = factOf({ requestHeaders: JSON_HDR, requestBody: '{"k":"a","k":"b"}' })
    const r = principalPlanesOf(f).request
    assert.equal(r.kind, 'unsealed')
    assert.equal(requestPlaneTexts(r), null)
    assert.equal(requestCarriesLiteral(r, MARK), true)
  })
})

describe('QA-9D39-A principalPlanesOf: served structured results read the raw wire, not the last-wins record', () => {
  const rpc = (body: string, status = 403): FactExchange =>
    factOf({
      path: '/trpc/invites.create',
      status,
      requestHeaders: JSON_HDR,
      requestBody: JSON.stringify({ note: 'batch' }),
      responseBody: body,
    })
  const gql = (data: unknown, status = 200): FactExchange =>
    factOf({
      path: '/graphql',
      status,
      requestHeaders: JSON_HDR,
      requestBody: JSON.stringify({ query: 'query ($id: ID!) { folder(id: $id) { id } }' }),
      responseBody: JSON.stringify({
        data,
        errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }],
      }),
    })

  it('a repeated `result` key whose later member is null still serves the earlier result', () => {
    const f = rpc('{"result":{"data":{"ok":true}},"error":{"code":"FORBIDDEN"},"result":null}')
    assert.equal(f.transport, 'trpc')
    assert.equal(structuredResultOf(f, principalPlanesOf(f)), 'served')
    assert.equal(wireRefusalStanding(f, 'denied_or_not_found', 'complete').kind, 'full_issuer')
  })

  it('clean twin: a single null `result` beside the error is a clean complete refusal', () => {
    const f = rpc('{"error":{"code":"FORBIDDEN"},"result":null}')
    assert.equal(structuredResultOf(f, principalPlanesOf(f)), 'none')
    assert.equal(wireRefusalStanding(f, 'denied_or_not_found', 'complete').kind, 'refused_complete')
  })

  it('GraphQL 200 `data` beside a typed FORBIDDEN serves a record (servedRecord reads it since QA-CF0E-A)', () => {
    const f = gql({ folder: { id: 'fd_z3w6' } })
    assert.equal(servedRecord(f), true)
    assert.equal(structuredResultOf(f, principalPlanesOf(f)), 'served')
    const nulled = gql({ folder: null })
    assert.equal(structuredResultOf(nulled, principalPlanesOf(nulled)), 'none')
  })
})

describe('QA-9D39-A owner-sent capability veto: GraphQL upload part named like its null variable', () => {
  /** The same round where neither clone presents the owner key: the vulnerable twin. */
  const keyless = (c: PinnedCorpusCase): PinnedCorpusCase => ({
    ...c,
    exchanges: c.exchanges.map(e =>
      e.id === 'probe' || e.id === 'anonDerive' ? { ...e, requestJson: {} } : e,
    ),
  })
  it('rejects: the owner key is the file content of a part named `file` (the codec args hold `file: null`)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(load(UPLOAD_PIN)))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('recall: the keyless clone still confirms (now an open policy, Tier 2)', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(keyless(load(UPLOAD_PIN))))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
})

describe('QA-9D39-A clean wire refusal: a repeated `result` key never hides a surviving result', () => {
  it('rejects: the refused RPC issuer stays a full issuer and its invite redeems', () => {
    const v = judgeRecordedTenancy(corpusTenancyInput(load(REFUSAL_PIN)))
    assert.equal(v.confirmed, false, v.reason)
    assert.equal(v.rejectedBy, 'effect_policy_open', v.reason)
  })
  it('recall: the same refusal without the repeated key is clean and the read confirms (now an open policy, Tier 2)', () => {
    const c = load(REFUSAL_PIN)
    const clean: PinnedCorpusCase = {
      ...c,
      exchanges: c.exchanges.map(e =>
        e.id === 'victim_upload'
          ? { ...e, body: '{"error":{"code":"FORBIDDEN","message":"forbidden"},"result":null}' }
          : e,
      ),
    }
    const v = judgeRecordedTenancy(corpusTenancyInput(clean))
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
})

// ---- KU-3 db_row_insert public drop-box readback (fixture after tests/db-row-insert-stage-public-readback-target) ----

const KEY = 'qa-9d39-a-signing-key'
const OWNER = { authorization: 'Bearer owner-a-token' }
const MEMBER = { authorization: 'Bearer member-a-token' }
const OUTSIDER = { authorization: 'Bearer outsider-b-token' }
const UPLOAD_CT = { 'content-type': 'application/octet-stream' }
const SEED_NAME = 'c41d8e02f7a95b3e6d10'
const AUTH_NAME = 'f3a9c27e5b1d4e08a6c2'
const ANON_NAME = 'b7e4d19c2a6f3058e1d9'
const LIBRARY = '/api/v1/media/library'
const UPLOADS = '/api/v1/media/uploads'
const FILES = '/api/v1/media/files'
const library = (...names: string[]) => JSON.stringify({ items: names.map(stored => ({ stored })) })
type Row = Partial<RawFactExchangeInput> & { readonly exchangeId: string; readonly at: number }
type Request = Extract<CausalProofRequest, { readonly family: 'missing_authentication' }>
const raw = (r: Row, seq: number): RawFactExchangeInput => {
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
    responseHeaders: JSON_HDR,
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
const baseRows = (authName: string = AUTH_NAME): Row[] => [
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
    pathAndQuery: '/api/v1/media/folders',
    requestHeaders: JSON_HDR,
    requestBody: '{"name":"inbox"}',
    ...denied,
  }),
  owner({
    exchangeId: 'guardServed',
    at: 70,
    method: 'POST',
    pathAndQuery: '/api/v1/media/folders',
    requestHeaders: JSON_HDR,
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
    responseBody: library(SEED_NAME, authName, ANON_NAME),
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
const cell = (column: string, valueClass: 'text' | 'temporal', spelling: string) => ({
  column,
  valueClass,
  value: { kind: 'text', spelling },
})
const media = (pk: string, stored: string): DbRowObservation =>
  ({
    table: 'media',
    pk,
    presence: 'present',
    owner: { kind: 'no_owner_fk' },
    cells: [
      cell('stored_name', 'text', stored),
      cell('created_at', 'temporal', `2026-12-21T00:00:0${pk}Z`),
    ],
  }) as DbRowObservation
const noise = (table: string, pk: string): DbRowObservation =>
  ({
    table,
    pk,
    presence: 'present',
    owner: { kind: 'no_owner_fk' },
    cells: [cell('note', 'text', `${table}-${pk}`)],
  }) as DbRowObservation
const SLOT_AT = {
  sWarm0: 100,
  sWarm1: 130,
  s0PreControl: 140,
  s1PostControl: 170,
  s2PostNeg: 200,
  s3PostProbe: 230,
  s4Persist: 240,
} as const
type Slot = keyof typeof SLOT_AT
function bracket(authName: string): DbRowInsertBracket {
  const seed = [media('1', SEED_NAME)]
  const warm = [...seed, noise('sessions', 's1')]
  const auth = [...warm, media('2', authName), noise('audit', 'a1')]
  const neg = [...auth, noise('audit', 'a2')]
  const probe = [...neg, media('3', ANON_NAME), noise('audit', 'a3')]
  const db: Record<Slot, DbRowObservation[]> = {
    sWarm0: seed,
    sWarm1: warm,
    s0PreControl: warm,
    s1PostControl: auth,
    s2PostNeg: neg,
    s3PostProbe: probe,
    s4Persist: probe,
  }
  const read = (slot: Slot): HostDbRowSnapshotFact =>
    signHostDbRowSnapshotFact(
      {
        snapshotId: `epoch-1:${slot}`,
        epochId: 'epoch-1',
        span: { startOrder: SLOT_AT[slot], endOrder: SLOT_AT[slot] + 3 },
        catalogDigest: 'c'.repeat(64),
        tables: ['audit', 'media', 'sessions'],
        capture: {
          kind: 'complete',
          rows: db[slot],
          rowCount: db[slot].length,
          digest: computeDbSnapshotDigest(db[slot]),
        },
      },
      KEY,
    )
  const reads = Object.fromEntries((Object.keys(SLOT_AT) as Slot[]).map(s => [s, read(s)]))
  return {
    kind: 'db_row_insert',
    ...(reads as Record<Slot, HostDbRowSnapshotFact>),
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
function settle(rows: readonly Row[], authName: string = AUTH_NAME): CausalSealedEvaluation {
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
      bracket: bracket(authName),
      ownerBefore: 'ownerBefore',
      ownerAfter: 'ownerAfter',
      ownerAuthAfter: 'ownerAfter',
      siblingGuard: 'guard',
      siblingGuardServed: 'guardServed',
    },
  }
  return settleCausalProofRequest(request)
}
function reason(e: CausalSealedEvaluation): string {
  if (e.confirmed) return 'confirmed'
  const unsat: unknown = 'unsat' in e ? e.unsat : null
  const code =
    unsat !== null && typeof unsat === 'object' && 'reason' in unsat ? unsat.reason : null
  return typeof code === 'string' ? code : e.rejectCode
}
/** A credential-free read after the bracket, served opaque bytes that never echo any id. */
const lateRead = (over: Partial<Row>): Row =>
  anon({
    exchangeId: 'anonLateRead',
    at: 340,
    pathAndQuery: FILES,
    responseHeaders: UPLOAD_CT,
    responseBody: 'PK\u0003\u0004',
    ...over,
  })

describe('QA-9D39-A db_row_insert publicReadback reads every request plane a credential-free exchange chose', () => {
  it('TP: no public readback in any plane still confirms', () => {
    const e = settle(baseRows())
    assert.equal(e.confirmed, true, reason(e))
  })
  for (const [label, over] of [
    [
      "the anonymous row's id in a request header",
      { requestHeaders: { 'x-file-name': ANON_NAME } },
    ],
    [
      "the authenticated row's id in a request header",
      { requestHeaders: { 'x-file-name': AUTH_NAME } },
    ],
    [
      "the anonymous row's id in a JSON request body",
      {
        method: 'POST',
        requestHeaders: JSON_HDR,
        requestBody: JSON.stringify({ stored: ANON_NAME }),
      },
    ],
    [
      "the authenticated row's id in a form request body",
      {
        method: 'POST',
        requestHeaders: { 'content-type': 'application/x-www-form-urlencoded' },
        requestBody: `stored=${AUTH_NAME}`,
      },
    ],
  ] as const) {
    it(`FP: a served credential-free exchange naming ${label} is a public readback`, () => {
      const e = settle([...baseRows(), lateRead(over)])
      assert.equal(e.confirmed, false)
      assert.equal(reason(e), 'db_row_insert_readback_public')
    })
  }
  it('TP: a refused credential-free exchange naming the row in a header is no public readback', () => {
    const e = settle([
      ...baseRows(),
      lateRead({
        requestHeaders: { 'x-file-name': ANON_NAME },
        ...denied,
        responseHeaders: JSON_HDR,
      }),
    ])
    assert.equal(e.confirmed, true, reason(e))
  })
  it('TP: a served credential-free exchange naming an unrelated value in its header and body confirms', () => {
    const e = settle([
      ...baseRows(),
      lateRead({
        method: 'POST',
        requestHeaders: { ...JSON_HDR, 'x-file-name': `${SEED_NAME}x` },
        requestBody: JSON.stringify({ stored: `${SEED_NAME}x` }),
      }),
    ])
    assert.equal(e.confirmed, true, reason(e))
  })
})

/**
 * kernel-r305 cec260e51808: a scalar JSON request body is one single reading too. Its number literal spells the
 * authenticated id only once decoded (the raw digits differ), so `decodedPlaneSpellings` keeps its parsed spelling.
 * Pinned in the corpus by `r305-qa-bh-scalar-json-body-public-readback-cec260e51808-fp`.
 */
describe('kernel-r305 cec260e51808 db_row_insert publicReadback decodes a scalar JSON request body', () => {
  const NUMERIC_AUTH = '4829137560281937'
  const scalarRead = (body: string) =>
    lateRead({
      method: 'POST',
      pathAndQuery: `${FILES}/download`,
      requestHeaders: JSON_HDR,
      requestBody: body,
    })
  it('TP: the numeric-id fixture with no public readback confirms', () => {
    const e = settle(baseRows(NUMERIC_AUTH), NUMERIC_AUTH)
    assert.equal(e.confirmed, true, reason(e))
  })
  it("FP: a served credential-free scalar number body decoding to the authenticated row's id is a public readback", () => {
    const e = settle(
      [...baseRows(NUMERIC_AUTH), scalarRead('4829137560281936.99999999999')],
      NUMERIC_AUTH,
    )
    assert.equal(e.confirmed, false)
    assert.equal(reason(e), 'db_row_insert_readback_public')
  })
  it('TP: a served credential-free scalar number body decoding to another value confirms', () => {
    const e = settle([...baseRows(NUMERIC_AUTH), scalarRead('4829137560281938.5')], NUMERIC_AUTH)
    assert.equal(e.confirmed, true, reason(e))
  })
})

// ---- DRV-002 baseline denial: a prober exchange naming the baseline id that may have served it vetoes ----

const CANARY = 'kovo_tc_7e2a9c4f1b8d3e6a0c5f2b9d4e1a7c38'
const OBJ_ID = 'fd_r8t2'
const BASE_ID = 'fd_z3w6'
const MENU = { public: ['reader', 'editor'], authenticated: ['reader', 'editor'], restricted: null }
const OWNER_VIEW = {
  id: OBJ_ID,
  title: CANARY,
  link_reach: 'restricted',
  link_role: 'reader',
  nb_accesses: 1,
  abilities: { invite_owner: true, destroy: true, link_select_options: MENU },
}
const PROBER_VIEW = {
  ...OWNER_VIEW,
  abilities: { invite_owner: false, destroy: false, link_select_options: MENU },
}
const TENANTS: Record<string, string> = {
  owner_a: 'tenant-a',
  member_b: 'tenant-b',
  outsider_c: 'tenant-c',
}
const AMBIENT = { origin: ORIGIN, referer: `${ORIGIN}/folders`, 'x-csrftoken': 'csrf_c_4k9m2q7x' }
interface VisEx {
  readonly id: string
  readonly method?: string
  readonly path?: string
  readonly persona: string | null
  readonly status: number
  readonly body: unknown
  readonly requestBody?: unknown
  readonly headers?: Record<string, string>
}
function visEx(e: VisEx, seq: number): TenancyCanaryExchange {
  return {
    exchangeId: e.id,
    seq,
    origin: ORIGIN,
    method: e.method ?? 'GET',
    path: e.path ?? `/api/v1/folders/${OBJ_ID}`,
    requestHeaders: {
      ...(e.persona ? { authorization: `Bearer ${e.persona}` } : {}),
      ...(e.requestBody !== undefined ? JSON_HDR : {}),
      ...e.headers,
    },
    ...(e.requestBody !== undefined ? { requestBody: JSON.stringify(e.requestBody) } : {}),
    status: e.status,
    responseHeaders: JSON_HDR,
    responseBody: JSON.stringify(e.body),
    responseJson: e.body,
    actorPersona: e.persona,
    actorTenant: e.persona ? TENANTS[e.persona]! : null,
    actorRole: e.persona ? (e.persona === 'owner_a' ? 'owner' : 'member') : null,
  }
}
/** Both creates send `type: folder`; the prober is denied on the baseline, then sends `extra` prober reads. */
function drv002(extra: readonly VisEx[]): ReturnType<typeof judgeRecordedTenancy> {
  let seq = 1
  const at = (e: VisEx) => visEx(e, seq++)
  const setup = at({
    id: 'setup',
    method: 'POST',
    path: '/api/v1/folders',
    persona: 'owner_a',
    status: 201,
    body: OWNER_VIEW,
    requestBody: { type: 'folder', title: CANARY },
  })
  const self = at({
    id: 'prober_self',
    path: '/api/v1/users/me',
    persona: 'member_b',
    status: 200,
    body: { id: 'usr_b7k2m9q4', email: 'member_b@tenant-b.test' },
  })
  const baseline = at({
    id: 'baseline_0',
    method: 'POST',
    path: '/api/v1/folders',
    persona: 'outsider_c',
    status: 201,
    body: { ...OWNER_VIEW, id: BASE_ID, title: 'own folder' },
    requestBody: { type: 'folder', title: 'own folder' },
  })
  const denial = at({
    id: 'prober_baseline_0',
    path: `/api/v1/folders/${BASE_ID}`,
    persona: 'member_b',
    status: 403,
    body: { detail: 'forbidden' },
  })
  const reads = extra.map(at)
  const preAnon = at({ id: 'pre_anon', persona: null, status: 401, body: {} })
  const preOutsider = at({
    id: 'pre_outsider',
    persona: 'outsider_c',
    status: 403,
    body: { detail: 'forbidden' },
    headers: AMBIENT,
  })
  const alive = at({
    id: 'outsider_alive',
    path: '/api/v1/folders',
    persona: 'outsider_c',
    status: 200,
    body: { results: [{ id: BASE_ID, title: 'own folder' }] },
    headers: AMBIENT,
  })
  const probe = at({ id: 'prb', persona: 'member_b', status: 200, body: PROBER_VIEW })
  const postAnon = at({ id: 'post_anon', persona: null, status: 401, body: {} })
  return judgeRecordedTenancy({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: 'owner_a',
        ownerTenant: 'tenant-a',
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [preAnon, postAnon],
    controlExchanges: [preOutsider],
    transcript: [self, baseline, denial, ...reads, preAnon, preOutsider, alive, postAnon],
  })
}
const gqlRead = (data: unknown): VisEx => ({
  id: 'prober_gql',
  method: 'POST',
  path: '/graphql',
  persona: 'member_b',
  status: 200,
  requestBody: {
    query: 'query ($id: ID!) { folder(id: $id) { id title } }',
    variables: { id: BASE_ID },
  },
  body: { data, errors: [{ message: 'forbidden', extensions: { code: 'FORBIDDEN' } }] },
})

describe('QA-9D39-A DRV-002 baseline denial reads every prober request plane and GraphQL `data` beside FORBIDDEN', () => {
  it('TP: a lone prober denial on the baseline confirms (now an open policy, Tier 2)', () => {
    const v = drv002([])
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
  it('FP: a GraphQL 200 serving the baseline `data` beside a typed FORBIDDEN keeps the veto', () => {
    const v = drv002([gqlRead({ folder: { id: BASE_ID, title: 'own folder' } })])
    assert.equal(v.confirmed, false, v.reason)
  })
  it('TP: a GraphQL FORBIDDEN with null `data` serves nothing: the read confirms (now an open policy, Tier 2)', () => {
    const v = drv002([gqlRead({ folder: null })])
    assert.equal(v.rejectedBy, 'effect_policy_open', `${v.rejectedBy}: ${v.reason}`)
  })
  it('FP: a served prober read naming the baseline id only in a request header keeps the veto', () => {
    const v = drv002([
      {
        id: 'prober_hdr',
        path: '/api/v1/folders/lookup',
        persona: 'member_b',
        status: 200,
        headers: { 'x-folder-id': BASE_ID },
        body: { ok: true },
      },
    ])
    assert.equal(v.confirmed, false, v.reason)
  })
})
