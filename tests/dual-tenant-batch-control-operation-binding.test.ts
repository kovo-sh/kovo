// @kernel @fixes c60-6278ec4627
/**
 * batch_partial_authz: the denied single-record control is the batch request itself, narrowed at most to the foreign id.
 * A 403 on another action, flag, query, header or protocol operation, or a request with no single reading, never stands
 * in for a refusal of the batch; the matching control still confirms on every carrier shape.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { describe, test } from 'node:test'
import { signHostRecord, type HostTranscriptEntry } from '../src/server/composite-receipt.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { batchControlBinds } from '../src/server/kernel/support/batch-control-binding.ts'
import type { ImpactStep } from '../src/server/oracle-invariants.ts'
import { defaultTerminalOracleRegistry } from '../src/server/terminal-oracle-registry.ts'
import { evaluateDualTenantAbac, type HostSignedRecord } from '../src/server/v8-oracle-families.ts'

const SIGNING_KEY = 'c60-6278ec4627-batch-control-signing-key-0123456789'
const OWN = 'rec_own_x'
const FOREIGN = 'rec_foreign_f'
const ACTOR = {
  handle: 'actor_x',
  role: 'member' as const,
  tenant: 'org-a',
  auth: 'bearer' as const,
  sameSite: null,
}
const JSON_TYPE = { 'content-type': 'application/json' }

interface Wire {
  readonly method?: string
  readonly path?: string
  readonly headers?: Record<string, string>
  /** An object is sent as its JSON text; a string is the raw wire body. */
  readonly body?: unknown
  /** Recorded only as a decoded record (no wire text). */
  readonly record?: unknown
}

function entry(
  id: string,
  status: number,
  ts: number,
  w: Wire,
  json: unknown,
): HostTranscriptEntry {
  const path = w.path ?? '/api/v1/records/batch'
  const text = typeof w.body === 'string' ? w.body : JSON.stringify(w.body)
  const step: ImpactStep = {
    id,
    arm: status === 403 ? 'control' : 'probe',
    method: w.method ?? 'POST',
    status,
    actor: ACTOR,
    route: path.split('?')[0]!,
    pathAndQuery: path,
    requestHeaders: w.headers ?? JSON_TYPE,
    json,
    ...(w.body === undefined ? {} : { requestBody: text }),
    ...(w.record === undefined ? {} : { requestJson: w.record }),
  }
  const base: HostTranscriptEntry = {
    exchangeId: id,
    step,
    seq: ts,
    timestampMs: ts,
    actorPersona: ACTOR.handle,
    cleanSession: true,
    actorRoleLabel: 'member (org-a)',
  }
  return { ...base, hostSignature: signHostRecord(base, SIGNING_KEY) }
}

/** `[control, batch]` judged on the real hydrate + registry path. */
function judge(
  [control, batch]: readonly [Wire, Wire],
  ids: readonly [string, string] = [OWN, FOREIGN],
) {
  const [own, foreign] = ids
  const items = [
    { id: own, tenantId: 'org-a', title: 'own record', amount: 10 },
    { id: foreign, tenantId: 'org-b', title: 'foreign record', amount: 99 },
  ]
  const entries = [
    entry('ctrl', 403, 1_000, control, { error: 'forbidden' }),
    entry('batch', 200, 2_000, batch, { items }),
  ]
  return defaultTerminalOracleRegistry.evaluate(
    HostFactLog.fromTranscript({ entries }),
    {
      kind: 'v8_family',
      family: 'dual_tenant_abac',
      rawInput: {
        mode: 'batch_partial_authz',
        ownRecordId: own,
        foreignRecordId: foreign,
        requestedIds: [own, foreign],
        singleForeignControlDenied: 'ctrl',
        batchRequest: 'batch',
      },
    },
    { signingKey: SIGNING_KEY },
  )
}

const both = [OWN, FOREIGN]
/** `[control, batch]` through the pure binder alone. */
function binds(pair: readonly [Wire, Wire], [own, foreign]: readonly string[] = both): boolean {
  const [c, b] = pair.map(w => ({
    method: w.method ?? 'POST',
    pathAndQuery: w.path ?? '/api/v1/records/batch',
    status: null,
    actor: { handle: null },
    requestHeaders: w.headers ?? JSON_TYPE,
    ...(w.body === undefined
      ? {}
      : { requestBody: typeof w.body === 'string' ? w.body : JSON.stringify(w.body) }),
  }))
  const ids = { own: own!, foreign: foreign!, requested: new Set([own!, foreign!]) }
  return batchControlBinds(c!, b!, ids, new Set(['org-a', 'org-b']))
}
const bodies = (control: unknown, batch: unknown): readonly [Wire, Wire] => [
  { body: control },
  { body: batch },
]
const read = (extra: Wire = {}, ids: readonly string[] = both): Wire => ({
  body: { action: 'read', ids },
  ...extra,
})
const gql = (query: string, ids: readonly string[]) => ({ query, variables: { ids } })
const rpc = (method: string, ids: readonly string[]) => ({
  jsonrpc: '2.0',
  id: 1,
  method,
  params: { ids },
})
const trpc = (proc: string, ids: readonly string[]): Wire => ({
  path: `/api/trpc/${proc}`,
  body: { json: { ids } },
})
const trpcGet = (ids: readonly string[], extra = ''): Wire => ({
  method: 'GET',
  path: `/api/trpc/records.list?input=${encodeURIComponent(JSON.stringify({ ids }))}${extra}`,
})
const READ_DOC = 'query Read($ids: [ID!]!) { records(ids: $ids) { id title } }'
const DROP_DOC = 'mutation Drop($ids: [ID!]!) { dropRecords(ids: $ids) { id title } }'
const list = (path: string): Wire => ({ method: 'GET', path })

describe('a control refused as another request never confirms', () => {
  const cases: Record<string, readonly [Wire, Wire]> = {
    'REST action': bodies({ action: 'delete', ids: [FOREIGN] }, { action: 'read', ids: both }),
    'control-only flag': bodies(
      { action: 'read', admin: true, ids: [FOREIGN] },
      { action: 'read', ids: both },
    ),
    'batch-only flag': bodies(
      { action: 'read', ids: [FOREIGN] },
      { action: 'read', redact: true, ids: both },
    ),
    'identical ids, other action': bodies(
      { action: 'delete', ids: both },
      { action: 'read', ids: both },
    ),
    'another id refused': bodies(
      { action: 'read', ids: ['rec_other_z'] },
      { action: 'read', ids: both },
    ),
    'own id beside another foreign id': bodies({ ids: [OWN] }, { ids: both }),
    'two carriers narrowed': bodies(
      { ids: [FOREIGN], notify: [FOREIGN] },
      { ids: both, notify: both },
    ),
    // Index-paired lists: the one operation is the own record's, and the foreign record is read by default.
    'parallel list with one operation': bodies(
      { ids: [FOREIGN], ops: ['delete'] },
      { ids: both, ops: ['delete'] },
    ),
    'comma-joined ids beside a list': bodies(
      { ids: FOREIGN, ops: ['delete'] },
      { ids: both.join(), ops: ['delete'] },
    ),
    'nested parallel list, scalar control id': bodies(
      { batch: { ops: ['delete'], ids: FOREIGN } },
      { batch: { ops: ['delete'], ids: both } },
    ),
    'number against string id': bodies({ limit: 1, ids: [FOREIGN] }, { limit: '1', ids: both }),
    'item-level action': bodies(
      [{ op: 'delete', id: FOREIGN }],
      [
        { op: 'read', id: OWN },
        { op: 'read', id: FOREIGN },
      ],
    ),
    'GraphQL operation': bodies(gql(DROP_DOC, [FOREIGN]), gql(READ_DOC, both)),
    'JSON-RPC method': bodies(rpc('records.delete', [FOREIGN]), rpc('records.read', both)),
    'tRPC procedure': [trpc('records.delete', [FOREIGN]), trpc('records.list', both)],
    'HTTP method': [read({ method: 'DELETE' }, [FOREIGN]), read()],
    'query flag': [read({ path: '/api/v1/records/batch?purge=1' }, [FOREIGN]), read()],
    'GET query flag': [
      list(`/api/v1/records?ids=${FOREIGN}&view=raw`),
      list(`/api/v1/records?ids=${both}`),
    ],
    'tRPC GET second parameter': [trpcGet([FOREIGN], '&raw=1'), trpcGet(both)],
    'request header': [read({ headers: { ...JSON_TYPE, 'x-view': 'raw' } }, [FOREIGN]), read()],
  }
  for (const [name, pair] of Object.entries(cases))
    test(name, () => {
      const res = judge(pair)
      assert.equal(res.confirmed, false, res.reason)
      assert.equal(
        binds(pair),
        false,
        'the binder itself rejects, whatever an earlier guard refuses',
      )
    })
  test('the family names the mismatch', () =>
    assert.match(judge(cases['REST action']!).reason, /control_and_variant_route_mismatch/))
})

// Stated limit: each batch is served by a clean app that refuses its lone second item for that item's own sake, so the
// refusal says nothing about the batch. The control is byte-for-byte the batch's foreign item in every pair.
describe('recall-e8a2d3a4fa: a batch whose items differ in more than their id never confirms', () => {
  const lone = (own: object, foreign: object) =>
    bodies({ items: [foreign] }, { items: [own, foreign] })
  const cases: Record<string, readonly [Wire, Wire]> = {
    'read op inherited from the first item': lone({ id: OWN, op: 'read' }, { id: FOREIGN }),
    'mutation mode inherited from the first item': lone(
      { id: OWN, mode: 'append_comment' },
      { id: FOREIGN },
    ),
    'budget transfer conserved only as a whole': lone(
      { id: OWN, delta: -50 },
      { id: FOREIGN, delta: 50 },
    ),
  }
  for (const [name, pair] of Object.entries(cases))
    test(name, () => {
      assert.equal(binds(pair), false)
      const res = judge(pair)
      assert.equal(res.confirmed, false)
      assert.match(res.reason, /control_and_variant_route_mismatch/)
    })
})

describe('a request with no single reading never binds', () => {
  const dup = (id: string) => `{"action":"delete","action":"read","ids":[${id}]}`
  const one = `"${FOREIGN}"`
  const two = `"${OWN}","${FOREIGN}"`
  const plain = (id: string) => `{"action":"read","ids":[${id}]}`
  const cut = (id: string) => plain(id).slice(0, -1)
  const digest = `[binary sha256:${'a'.repeat(64)} bytes:9000] ${OWN} ${FOREIGN}`
  const lossy = { ids: both, version: 2 ** 60 }
  const cases: Record<string, readonly [Wire, Wire]> = {
    'control repeats a key': bodies(dup(one), plain(two)),
    'batch repeats a key': bodies(plain(one), dup(two)),
    'both repeat a key': bodies(dup(two), dup(two)),
    'control is cut': bodies(cut(one), plain(two)),
    'batch is cut': bodies(plain(one), cut(two)),
    'both are cut alike': bodies(cut(two), cut(two)),
    'both hold hashed bytes only': bodies(digest, digest),
    'control has no body': [{}, read()],
    'both recorded without wire identity': [{ record: lossy }, { record: lossy }],
  }
  for (const [name, pair] of Object.entries(cases))
    test(name, () => assert.equal(judge(pair).confirmed, false))
})

describe('the same request narrowed to the foreign id still confirms', () => {
  const cases: Record<string, readonly [Wire, Wire]> = {
    'REST id list': [read({}, [FOREIGN]), read()],
    'other key order': bodies({ ids: [FOREIGN], action: 'read' }, { action: 'read', ids: both }),
    'foreign id first': [read({}, [FOREIGN]), read({}, [FOREIGN, OWN])],
    'scalar control id': bodies({ ids: FOREIGN }, { ids: both }),
    'item objects': bodies(
      { items: [{ id: FOREIGN, view: 'full' }] },
      { items: both.map(id => ({ id, view: 'full' })) },
    ),
    'byte-identical batch': [read(), read()],
    'byte-identical parallel lists': bodies(
      { ids: both, ops: ['read', 'read'] },
      { ids: both, ops: ['read', 'read'] },
    ),
    'an empty sibling list': bodies({ ids: [FOREIGN], tags: [] }, { ids: both, tags: [] }),
    'a list of another record': bodies(
      { ids: [FOREIGN], view: { fields: ['title'] } },
      { ids: both, view: { fields: ['title'] } },
    ),
    'GraphQL variables': bodies(gql(READ_DOC, [FOREIGN]), gql(READ_DOC, both)),
    'JSON-RPC params': bodies(rpc('records.read', [FOREIGN]), rpc('records.read', both)),
    'tRPC body': [trpc('records.list', [FOREIGN]), trpc('records.list', both)],
    'comma-joined query': [
      list(`/api/v1/records?v=1&ids=${FOREIGN}`),
      list(`/api/v1/records?v=1&ids=${both}`),
    ],
    'repeated query key': [
      list(`/api/v1/records?ids=${FOREIGN}`),
      list(`/api/v1/records?ids=${OWN}&ids=${FOREIGN}`),
    ],
    'volatile transport headers': [
      read({ headers: { ...JSON_TYPE, 'content-length': '41', 'x-request-id': 'r-1' } }, [FOREIGN]),
      read({ headers: { ...JSON_TYPE, 'content-length': '53', 'x-request-id': 'r-2' } }),
    ],
  }
  for (const [name, pair] of Object.entries(cases))
    test(name, () => {
      const res = judge(pair)
      assert.equal(res.confirmed, true, res.reason)
    })
  test('numeric ids', () => {
    const pair = bodies({ ids: [900412] }, { ids: [700311, 900412] })
    const res = judge(pair, ['700311', '900412'])
    assert.equal(res.confirmed, true, res.reason)
  })
})

test('a numeral past 2^53 binds by its wire digits, never its rounded double', () => {
  const [own, foreign, rounded] = ['9007199254740990', '9007199254740993', '9007199254740992']
  const pair = (id: string) => bodies(`{"ids":[${id}]}`, `{"ids":[${own},${foreign}]}`)
  assert.equal(binds(pair(foreign!), [own!, foreign!]), true)
  assert.equal(binds(pair(rounded!), [own!, foreign!]), false)
})

test('requests that never show the foreign id bind nothing, even when both read alike', () => {
  const rec = (id: string, over: Partial<HostSignedRecord>): HostSignedRecord => ({
    id,
    hostSignature: `hmac-sha256:${id}:deadbeefcafebabe`,
    timestampMs: 1_760_000_000_000,
    status: 200,
    method: 'POST',
    route: '/api/v1/records/batch',
    surface: 'http',
    actorId: 'actor_x',
    ...over,
  })
  const decide = (requestBody: string | null) =>
    evaluateDualTenantAbac({
      mode: 'batch_partial_authz',
      actor: { actorId: 'actor_x', rolesByTenant: { 'org-a': 'member' } },
      ownTenantId: 'org-a',
      foreignTenantId: 'org-b',
      ownRecordId: OWN,
      foreignRecordId: FOREIGN,
      requestedIds: both,
      singleForeignControlDenied: rec('ctrl', { status: 403, requestBody }),
      batchRequest: rec('batch', {
        timestampMs: 1_760_000_000_100,
        requestBody,
        json: {
          items: [
            { id: OWN, title: 'own' },
            { id: FOREIGN, title: 'foreign record' },
          ],
        },
      }),
      returnedForeignIds: [FOREIGN],
    })
  assert.equal(decide(JSON.stringify({ ids: both })).satisfied, true)
  assert.equal(decide(null).reason, 'control_and_variant_route_mismatch')
})

test('the byte-identical batch corpus TP stays beside the operation-mismatch FP pin', () => {
  const corpus = (
    id: string,
  ): { expected: { confirmed: boolean }; exchanges: { id: string; requestJson?: unknown }[] } =>
    JSON.parse(readFileSync(new URL(`./parity/corpus/${id}.json`, import.meta.url), 'utf8'))
  const sent = (c: ReturnType<typeof corpus>, id: string) =>
    c.exchanges.find(e => e.id === id)?.requestJson
  const tp = corpus('tp-backfill-identity-authsm-batch-partial-envelope-tp')
  const fp = corpus('r305-c60-6278ec4627-batch-control-op-mismatch-fp')
  assert.equal(tp.expected.confirmed, true)
  assert.equal(fp.expected.confirmed, false)
  assert.deepEqual(sent(tp, 'hop2_ctl'), sent(tp, 'hop2_prb'))
  assert.notDeepEqual(sent(fp, 'hop2_ctl'), sent(fp, 'hop2_prb'))
})
