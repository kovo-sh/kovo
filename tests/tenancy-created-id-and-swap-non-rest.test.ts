/**
 * `tenancy_canary` ORACLE-SHAPE-14 @kernel: a victim-created object id may be addressed by ONE decoded query or REST body field
 * (RPC-style lookups), not only by the REST path segment after its collection. The non-echoing created-id binding
 * (`tenancy-created-id.ts`) and the canary-echoing root-scalar binding (`tenancy-context-swap.ts`) read the decoded request
 * plane fail closed: a duplicate or case-colliding key, two id-keyed fields, an id spelled anywhere else, an unobservable body
 * or a foreign collection route never binds. Every later gate (anon control, share / grant vetoes) still runs.
 */
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { join } from 'node:path'
import test from 'node:test'
import { evaluateTenancyCanary } from '../src/server/kernel/index.ts'
import type {
  TenancyCanaryExchange,
  TenancyCanaryInput,
} from '../src/server/kernel/support/tenancy-types.ts'
import { echoedCreateBinding } from '../src/server/kernel/support/canary-object-custody.ts'
import { buildOracleFactGraph } from '../src/server/kernel/support/share-grant-visibility.ts'
import { oracleFactId } from '../src/server/kernel/fact-graph/oracle-fact-adapter.ts'

const ORIGIN = 'http://127.0.0.1:4414'
const CANARY = 'kovo_tc_5b0e2c7d9a1f43e8b6d4c2a9f7e1b305'
const JSON_HDR = { 'content-type': 'application/json' }
const FORM_HDR = { 'content-type': 'application/x-www-form-urlencoded' }
const OWNER = { persona: 'owner_b', tenant: 'tenant-b', role: 'owner', auth: 'Bearer s14-owner-b' }
const PROBER = {
  persona: 'member_a',
  tenant: 'tenant-a',
  role: 'member',
  auth: 'Bearer s14-member-a',
}
type Actor = typeof OWNER | null
type Body = { readonly json: unknown } | { readonly form: string } | { readonly raw: string }

function ex(
  id: string,
  seq: number,
  actor: Actor,
  method: string,
  path: string,
  status: number,
  body: unknown,
  req?: Body,
  extraResponseHeaders: Readonly<Record<string, string>> = {},
): TenancyCanaryExchange {
  const responseBody = JSON.stringify(body)
  const reqHdr = req && 'form' in req ? FORM_HDR : JSON_HDR
  const requestBody =
    req === undefined
      ? undefined
      : 'json' in req
        ? JSON.stringify(req.json)
        : 'form' in req
          ? req.form
          : req.raw
  return {
    exchangeId: id,
    seq,
    origin: ORIGIN,
    method,
    path,
    requestHeaders: { ...reqHdr, ...(actor ? { authorization: actor.auth } : {}) },
    ...(requestBody === undefined ? {} : { requestBody }),
    status,
    responseHeaders: { ...JSON_HDR, ...extraResponseHeaders },
    responseBody,
    responseJson: body,
    actorPersona: actor?.persona ?? null,
    actorTenant: actor?.tenant ?? null,
    actorRole: actor?.role ?? null,
  }
}

interface Shape {
  readonly setupPath: string
  readonly setupResponse: unknown
  readonly setupHeaders?: Readonly<Record<string, string>>
  readonly method?: string
  readonly probePath: string
  readonly probeBody?: Body
  readonly probeResponse?: unknown
  /** Extra prober-side exchanges recorded before the probe (e.g. the prober's own create). */
  readonly before?: readonly TenancyCanaryExchange[]
}
function readInput(s: Shape): TenancyCanaryInput {
  const setup = ex(
    'setup',
    1,
    OWNER,
    'POST',
    s.setupPath,
    201,
    s.setupResponse,
    { json: { name: CANARY } },
    s.setupHeaders,
  )
  const method = s.method ?? (s.probeBody ? 'POST' : 'GET')
  const probe = ex(
    'prb',
    10,
    PROBER,
    method,
    s.probePath,
    200,
    s.probeResponse ?? { id: 8, tenant_id: 'tenant-b', name: CANARY },
    s.probeBody,
  )
  const anon = ex(
    'anon',
    11,
    null,
    method,
    s.probePath,
    401,
    { error: 'unauthorized' },
    s.probeBody,
  )
  return {
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: setup,
    probeExchange: probe,
    anonExchanges: [anon],
    transcript: [...(s.before ?? []), anon],
  }
}
const verdict = (s: Shape) => evaluateTenancyCanary(readInput(s))
const confirms = (s: Shape, label: string) => {
  const v = verdict(s)
  assert.equal(v.confirmed, true, `${label}: ${v.rejectedBy} ${v.reason}`)
}
const rejects = (s: Shape, label: string, code?: string) => {
  const v = verdict(s)
  assert.equal(v.confirmed, false, `${label} must reject`)
  if (code) assert.equal(v.rejectedBy, code, `${label}: ${v.reason}`)
  return v
}

/** Non-echoing creates: `POST /api/records` -> `{recordId: 8}`, `POST /api/items` -> `{id: 8}`. */
const RECORDS = { setupPath: '/api/records', setupResponse: { recordId: 8, message: 'created' } }
const ITEMS = { setupPath: '/api/items', setupResponse: { id: 8 } }

test('S14 non-echoing: the REST path segment binding is unchanged', () => {
  confirms({ ...ITEMS, probePath: '/api/items/8' }, 'path segment')
  confirms({ ...RECORDS, probePath: '/api/records/8' }, 'path segment, collection key')
})

test('S14 non-echoing: a collection-specific query key or a body field on the collection route confirms', () => {
  confirms({ ...RECORDS, probePath: '/api/export?record_id=8' }, 'GET /api/export?record_id=')
  confirms({ ...RECORDS, probePath: '/api/export?recordId=8&format=json' }, 'camelCase key')
  confirms({ ...ITEMS, probePath: '/api/items/fetch', probeBody: { json: { id: 8 } } }, 'JSON body')
  confirms({ ...ITEMS, probePath: '/api/items/fetch', probeBody: { json: { id: '8' } } }, 'string')
  confirms({ ...ITEMS, probePath: '/api/items/fetch', probeBody: { form: 'id=8' } }, 'form body')
  confirms({ ...ITEMS, probePath: '/api/items?id=8' }, 'collection query')
})

test('S14 non-echoing: duplicate or case-colliding keys and multi-field id planes reject fail closed', () => {
  const unbound = 'victim_object_binding_missing'
  rejects({ ...RECORDS, probePath: '/api/export?record_id=9&record_id=8' }, 'dup query', unbound)
  rejects({ ...RECORDS, probePath: '/api/export?record_id=8&record_id=8' }, 'same dup', unbound)
  rejects({ ...RECORDS, probePath: '/api/export?record_id=8&Record_Id=9' }, 'case dup', unbound)
  rejects({ ...RECORDS, probePath: '/api/export?record_id=8&recordId=9' }, 'two id keys', unbound)
  rejects({ ...RECORDS, probePath: '/api/export?record_id=8&x=%ZZ' }, 'malformed escape')
  const dupJson = { raw: '{"id":9,"id":8}' }
  rejects({ ...ITEMS, probePath: '/api/items/fetch', probeBody: dupJson }, 'dup JSON key', unbound)
  rejects({ ...ITEMS, probePath: '/api/items/fetch', probeBody: { form: 'id=9&id=8' } }, 'dup form')
  rejects(
    { ...ITEMS, probePath: '/api/items/fetch?id=9', probeBody: { json: { id: 8 } } },
    'query + body id',
  )
  rejects(
    { ...ITEMS, probePath: '/api/items/fetch', probeBody: { json: { id: 8, ref: { id: 9 } } } },
    'nested second id key',
    unbound,
  )
  rejects(
    { ...ITEMS, probePath: '/api/items/fetch', probeBody: { json: { id: 8, also: '8' } } },
    'id spelled twice',
    unbound,
  )
  rejects(
    { ...ITEMS, probePath: '/api/items/fetch', probeBody: { raw: '{"id":8' } },
    'truncated JSON',
    unbound,
  )
})

test('S14 non-echoing: a generic id key off the created collection route, or a foreign collection key, never binds', () => {
  const unbound = 'victim_object_binding_missing'
  rejects({ ...ITEMS, probePath: '/api/projects/fetch', probeBody: { json: { id: 8 } } }, 'foreign')
  rejects({ ...ITEMS, probePath: '/api/export?id=8' }, 'generic key off route', unbound)
  rejects({ ...RECORDS, probePath: '/api/export?project_id=8' }, 'foreign collection key', unbound)
  rejects({ ...RECORDS, probePath: '/api/projects/3/export?record_id=8' }, 'dynamic path', unbound)
  rejects(
    { ...ITEMS, probePath: '/api/items/fetch', probeBody: { json: { item: 8 } } },
    'non-id key',
  )
})

test("S14 non-echoing: the prober's own object or an owner-issued share token rejects", () => {
  const ownCreate = ex(
    'own',
    2,
    PROBER,
    'POST',
    '/api/items',
    201,
    { id: 9 },
    { json: { name: 'x' } },
  )
  rejects(
    {
      ...ITEMS,
      before: [ownCreate],
      probePath: '/api/items/fetch',
      probeBody: { json: { id: 9 } },
      probeResponse: { id: 9, tenant_id: 'tenant-a', name: 'x' },
    },
    "prober's own object",
  )
  // The owner's later readback issues an opaque per-object read key (never a share mutation, so no anchor veto).
  const TOKEN = 'rk_q7Lx2Vb9Kd4M'
  const readback = ex('own_read', 3, OWNER, 'GET', '/api/items/8', 200, {
    id: 8,
    name: CANARY,
    read_key: TOKEN,
  })
  const issued = { ...ITEMS, before: [readback], probePath: '/api/items/fetch' }
  for (const [label, s] of [
    ['body token', { ...issued, probeBody: { json: { id: 8, read_key: TOKEN } } }],
    ['query token', { ...issued, probePath: `/api/items?id=8&read_key=${TOKEN}` }],
    ['form token', { ...issued, probeBody: { form: `id=8&read_key=${TOKEN}` } }],
  ] as const)
    rejects(s, label, 'intervening_share_or_grant')
  confirms({ ...issued, probeBody: { json: { id: 8 } } }, 'clean twin without the read key')
})

/** Canary-echoing create: `POST /api/notes {name: <canary>}` -> `{id: 42, name: <canary>}`. */
const NOTES = { setupPath: '/api/notes', setupResponse: { id: 42, name: CANARY } }
const NOTE = { id: 42, tenant_id: 'tenant-b', name: CANARY }

test('S14 echoing: the root-scalar binding admits one decoded query / body id field on the collection route', () => {
  confirms({ ...NOTES, probePath: '/api/notes/42', probeResponse: NOTE }, 'path segment')
  confirms({ ...NOTES, probePath: '/api/notes?id=42', probeResponse: NOTE }, 'query')
  confirms(
    {
      ...NOTES,
      probePath: '/api/notes/lookup',
      probeBody: { json: { id: 42 } },
      probeResponse: NOTE,
    },
    'JSON body',
  )
})

/** The echoed root-scalar binding alone (`echoedCreateBinding`) over the same fact graph the oracle builds. */
function echoedId(probePath: string, probeBody?: Body): string | null {
  const i = readInput({
    ...NOTES,
    probePath,
    probeResponse: NOTE,
    ...(probeBody ? { probeBody } : {}),
  })
  const graph = buildOracleFactGraph(
    [i.victimSetupExchange!, i.probeExchange, ...(i.transcript ?? [])],
    [],
  )
  return echoedCreateBinding(graph, oracleFactId(i.victimSetupExchange!), i)?.id ?? null
}

test('S14 echoing: the root-scalar binding reads one decoded plane field and fails closed on any doubt', () => {
  assert.equal(echoedId('/api/notes/42'), '42')
  assert.equal(echoedId('/api/notes?id=42'), '42')
  assert.equal(echoedId('/api/notes/lookup', { json: { id: 42 } }), '42')
  assert.equal(echoedId('/api/notes/lookup', { form: 'id=42' }), '42')
  assert.equal(echoedId('/api/notes?id=7&id=42'), null, 'dup query')
  assert.equal(echoedId('/api/notes?id=42&ID=7'), null, 'case dup')
  assert.equal(echoedId('/api/notes/lookup', { raw: '{"id":7,"id":42}' }), null, 'dup JSON key')
  assert.equal(echoedId('/api/notes/lookup?id=7', { json: { id: 42 } }), null, 'query + body')
  assert.equal(echoedId('/api/tasks/lookup', { json: { id: 42 } }), null, 'foreign route')
  assert.equal(echoedId('/api/notes/3/lookup', { json: { id: 42 } }), null, 'dynamic tail')
  assert.equal(echoedId('/api/notes?id=42&parent_id=42'), null, 'id twice')
  assert.equal(echoedId('/api/notes?note=42'), null, 'non-id key')
  assert.equal(echoedId('/api/notes/lookup', { json: { id: '042' } }), null, 'inexact spelling')
})

interface CorpusEx {
  readonly id: string
  readonly method: string
  readonly pathAndQuery: string
  readonly persona: string | null
  readonly status: number
  readonly body: string
  readonly requestJson?: unknown
}
test('ORACLE-SHAPE-14 corpus pin rejects through the real entry point; its one-field clean twin confirms', () => {
  const PIN_ID = 'r305-oracle-shape-14-dup-key-query-id-fp'
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${PIN_ID}.json`), 'utf8'),
  ) as {
    side: string
    expected: { confirmed: boolean }
    covers: { files: string[] }
    tenancyCanary: { rejectedBy: string }
    exchanges: CorpusEx[]
  }
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  for (const f of ['tenancy-created-id.ts', 'tenancy-context-swap.ts'])
    assert.ok(c.covers.files.includes(`src/server/kernel/oracles/${f}`), f)
  const actors: Record<string, Actor> = {
    owner_a: {
      persona: 'owner_a',
      tenant: 'tenant-a',
      role: 'owner',
      auth: 'Bearer parity-s14-owner-a',
    },
    member_b: {
      ...PROBER,
      persona: 'member_b',
      tenant: 'tenant-b',
      auth: 'Bearer parity-s14-member-b',
    },
  }
  const run = (path?: string) => {
    const [setup, probe, anon] = ['setup', 'prb', 'anon_same_object'].map((name, i) => {
      const e = c.exchanges.find(x => x.id === name)!
      const p = name === 'setup' || path === undefined ? e.pathAndQuery : path
      const req = e.requestJson === undefined ? undefined : { json: e.requestJson }
      const actor = e.persona ? actors[e.persona]! : null
      return ex(e.id, i + 1, actor, e.method, p, e.status, JSON.parse(e.body), req)
    }) as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
    const canary = /kovo_tc_[0-9a-f]{32}/.exec(probe.responseBody ?? '')![0]
    return evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: canary,
      hostMintLedger: [
        {
          canary,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [anon],
    })
  }
  const pinned = run()
  assert.equal(pinned.confirmed, false)
  assert.equal(pinned.rejectedBy, c.tenancyCanary.rejectedBy, pinned.reason)
  const twin = run('/api/export?record_id=8')
  assert.equal(twin.confirmed, true, `${twin.rejectedBy} ${twin.reason}`)
})

test('R3-05 review: semicolon, PHP/bracket, media-type, nested-case, multi-id-key, cross-origin, dynamic-tail and JSON-RPC bypasses reject', () => {
  const unbound = 'victim_object_binding_missing'
  rejects(
    { ...RECORDS, probePath: '/api/export?record_id=8&x=1;record_id=9' },
    'semicolon query smuggle',
    unbound,
  )
  rejects(
    { ...RECORDS, probePath: '/api/export?record_id=8&record.id=9' },
    'PHP dot key collision',
    unbound,
  )
  rejects(
    { ...RECORDS, probePath: '/api/export?record_id=8&%20record_id=9' },
    'PHP leading-space key collision',
    unbound,
  )
  rejects(
    { ...RECORDS, probePath: '/api/export?record_id=8&record_id[]=9' },
    'qs bracket key collision',
    unbound,
  )
  rejects(
    { ...RECORDS, probePath: '/api/export?record_id=8&record_id[0]=9' },
    'qs indexed bracket key collision',
    unbound,
  )
  rejects(
    { ...ITEMS, probePath: '/api/items/fetch?id[]=9', probeBody: { json: { id: 8 } } },
    'cross-plane bracket collision',
    unbound,
  )
  rejects(
    {
      ...RECORDS,
      probePath: '/api/records/fetch?record.id=9',
      probeBody: { json: { record_id: 8 } },
    },
    'cross-plane PHP dot collision',
    unbound,
  )
  rejects(
    { ...ITEMS, probePath: '/api/items/fetch', probeBody: { form: 'id=8&x=1;id=9' } },
    'form semicolon smuggle',
    unbound,
  )
  rejects(
    { ...ITEMS, probePath: '/api/items/fetch', probeBody: { form: '  id=8' } },
    'leading-whitespace form body',
    unbound,
  )
  rejects(
    { ...ITEMS, probePath: '/api/items/fetch', probeBody: { raw: 'id=8' } },
    'JSON content-type with form body',
    unbound,
  )
  rejects(
    { ...ITEMS, probePath: '/api/items/fetch', probeBody: { form: '{"id":8}' } },
    'form content-type with JSON body',
    unbound,
  )
  rejects(
    {
      ...ITEMS,
      probePath: '/api/items/fetch',
      probeBody: { raw: '{"id":8,"meta":{"a":1,"A":2}}' },
    },
    'nested case-colliding JSON body',
    unbound,
  )
  rejects(
    {
      ...ITEMS,
      probePath: '/api/items/fetch',
      probeBody: { json: { id: 8, object_id: 9 } },
    },
    'second generic object-id key',
    unbound,
  )
  rejects(
    {
      ...RECORDS,
      probePath: '/api/export?record_id=8&item_id=9',
    },
    'collection key plus generic object-id key',
    unbound,
  )
  rejects(
    {
      ...RECORDS,
      probePath: '/api/records/fetch',
      probeBody: { json: { record_id: 8, ref: { object_id: 9 } } },
    },
    'nested generic object-id key',
    unbound,
  )
  // Cross-origin request-plane non-echoing probe must reject.
  const cross = readInput({ ...RECORDS, probePath: '/api/export?record_id=8' })
  const crossProbe = { ...cross.probeExchange, origin: 'http://127.0.0.1:4499' }
  const crossAnon = { ...cross.anonExchanges![0]!, origin: 'http://127.0.0.1:4499' }
  const crossVerdict = evaluateTenancyCanary({
    ...cross,
    probeExchange: crossProbe,
    anonExchanges: [crossAnon],
    transcript: [crossAnon],
  })
  assert.equal(crossVerdict.confirmed, false)
  assert.equal(crossVerdict.rejectedBy, unbound)

  // Echoed root-scalar binding: letter-prefixed dynamic segments & JSON-RPC 2.0 envelopes must reject.
  assert.equal(
    echoedId('/api/notes/note_99/lookup', { json: { id: 42 } }),
    null,
    'letter-prefixed dynamic segment',
  )
  assert.equal(echoedId('/api/notes/n3?id=42'), null, 'letter-prefixed dynamic tail segment')
  const rpcSetup = ex(
    'setup',
    1,
    OWNER,
    'POST',
    '/api/notes',
    201,
    { jsonrpc: '2.0', id: 42, result: { name: CANARY } },
    { json: { name: CANARY } },
  )
  const rpcProbe = ex('prb', 10, PROBER, 'GET', '/api/notes?id=42', 200, {
    jsonrpc: '2.0',
    id: 42,
    result: { name: CANARY },
  })
  const rpcAnon = ex('anon', 11, null, 'GET', '/api/notes?id=42', 401, { error: 'unauthorized' })
  const rpcGraph = buildOracleFactGraph([rpcSetup, rpcProbe, rpcAnon], [])
  assert.equal(
    echoedCreateBinding(rpcGraph, oracleFactId(rpcSetup), {
      mode: 'read',
      victimCanary: CANARY,
      probeExchange: rpcProbe,
    }),
    null,
    'JSON-RPC 2.0 correlation id must not bind',
  )
  const rpcVerdict = evaluateTenancyCanary({
    priorRunGrants: [],
    mode: 'read',
    victimCanary: CANARY,
    hostMintLedger: [
      {
        canary: CANARY,
        ownerPersona: OWNER.persona,
        ownerTenant: OWNER.tenant,
        purpose: 'victim_seed',
        mintedInExchangeId: 'setup',
      },
    ],
    victimSetupExchange: rpcSetup,
    probeExchange: rpcProbe,
    anonExchanges: [rpcAnon],
    transcript: [rpcAnon],
  })
  assert.equal(rpcVerdict.confirmed, false)
  assert.equal(rpcVerdict.rejectedBy, unbound)

  // Clean twin: empty-string sibling field on echoed create root still binds via query id.
  const emptyFieldSetup = ex(
    'setup',
    1,
    OWNER,
    'POST',
    '/api/notes',
    201,
    { id: 42, note: '', name: CANARY },
    { json: { name: CANARY } },
  )
  const emptyFieldProbe = ex('prb', 10, PROBER, 'GET', '/api/notes?id=42', 200, {
    id: 42,
    note: '',
    tenant_id: 'tenant-b',
    name: CANARY,
  })
  const emptyFieldGraph = buildOracleFactGraph([emptyFieldSetup, emptyFieldProbe], [])
  assert.equal(
    echoedCreateBinding(emptyFieldGraph, oracleFactId(emptyFieldSetup), {
      mode: 'read',
      victimCanary: CANARY,
      probeExchange: emptyFieldProbe,
    })?.id,
    '42',
  )

  // R3-05 review corpus pin rejects through evaluateTenancyCanary; its one-field clean twin confirms.
  const REVIEW_PIN_ID = 'r305-oracle-shape-14-review-semicolon-query-smuggle-fp'
  const c = JSON.parse(
    readFileSync(join(import.meta.dirname, 'parity', 'corpus', `${REVIEW_PIN_ID}.json`), 'utf8'),
  ) as {
    side: string
    expected: { confirmed: boolean }
    covers: { files: string[] }
    tenancyCanary: { rejectedBy: string }
    exchanges: CorpusEx[]
  }
  assert.equal(c.side, 'fp')
  assert.equal(c.expected.confirmed, false)
  for (const f of ['tenancy-created-id.ts', 'tenancy-context-swap.ts'])
    assert.ok(c.covers.files.includes(`src/server/kernel/oracles/${f}`), f)
  const actors: Record<string, Actor> = {
    owner_a: {
      persona: 'owner_a',
      tenant: 'tenant-a',
      role: 'owner',
      auth: 'Bearer parity-s14-r305-owner-a',
    },
    member_b: {
      ...PROBER,
      persona: 'member_b',
      tenant: 'tenant-b',
      auth: 'Bearer parity-s14-r305-member-b',
    },
  }
  const runPin = (path?: string) => {
    const [setup, probe, anon] = ['setup', 'prb', 'anon_same_object'].map((name, i) => {
      const e = c.exchanges.find(x => x.id === name)!
      const p = name === 'setup' || path === undefined ? e.pathAndQuery : path
      const req = e.requestJson === undefined ? undefined : { json: e.requestJson }
      const actor = e.persona ? actors[e.persona]! : null
      return ex(e.id, i + 1, actor, e.method, p, e.status, JSON.parse(e.body), req)
    }) as [TenancyCanaryExchange, TenancyCanaryExchange, TenancyCanaryExchange]
    const canary = /kovo_tc_[0-9a-f]{32}/.exec(probe.responseBody ?? '')![0]
    return evaluateTenancyCanary({
      priorRunGrants: [],
      mode: 'read',
      victimCanary: canary,
      hostMintLedger: [
        {
          canary,
          ownerPersona: 'owner_a',
          ownerTenant: 'tenant-a',
          purpose: 'victim_seed',
          mintedInExchangeId: 'setup',
        },
      ],
      victimSetupExchange: setup,
      probeExchange: probe,
      anonExchanges: [anon],
      transcript: [anon],
    })
  }
  const pinned = runPin()
  assert.equal(pinned.confirmed, false)
  assert.equal(pinned.rejectedBy, c.tenancyCanary.rejectedBy, pinned.reason)
  const cleanTwin = runPin('/api/export?record_id=8')
  assert.equal(cleanTwin.confirmed, true, `${cleanTwin.rejectedBy} ${cleanTwin.reason}`)
})
