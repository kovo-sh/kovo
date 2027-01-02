/**
 * @kernel Rung-1 (<5s, $0) pins of two strict-0%-FP recall unlocks, real host and untouched wire seams throughout:
 *   - U-09: an `authority_twin_mass_assign` round that reads no schema of its own gets the run's pre-write restricting
 *     document re-fetched by the host, on a REST and on a GraphQL (decoded `opId`) probe. A document first read after a
 *     body-carrying write, one that changed since, and a field any declared media type leaves writable never confirm;
 *   - U-10: `prerequisite_omission` reads its runs through one GraphQL `POST` query (kernel pins over the recorded REST
 *     round, then a 127.0.0.1 app and its clean twin). A mutation, a batch, a tRPC `POST` (a mutation on that wire), a
 *     null root and a query that differs between runs never confirm.
 */
import assert from 'node:assert/strict'
import { randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, it, type TestContext } from 'node:test'
import {
  evaluateProtocolStateOracle,
  type ProtocolStateOracleRequest,
} from '../src/server/kernel/oracles/protocol-state.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

type Json = Record<string, unknown>
type Reply = readonly [status: number, body: unknown]
type App = (who: string, method: string, path: string, body: Json) => Reply
const NOT_FOUND: Reply = [404, { error: 'nf' }]

/** One run (one fact log) of the real scan runtime against a loopback `app`. */
async function runOver(t: TestContext, app: App) {
  const sent: string[] = []
  const srv = createServer((req, res) => {
    let raw = ''
    req.on('data', (c: Buffer) => (raw += c.toString('utf8')))
    req.on('end', () => {
      const path = new URL(req.url ?? '/', 'http://loopback').pathname
      const who = (req.headers.authorization ?? '').replace('Bearer tok-', '')
      sent.push(`${req.method} ${path}`)
      const [status, out] = app(who, req.method ?? 'GET', path, raw ? JSON.parse(raw) : {})
      res.writeHead(status, { 'content-type': 'application/json' })
      res.end(JSON.stringify(out))
    })
  })
  await new Promise<void>(r => srv.listen(0, '127.0.0.1', r))
  const member = (id: string) => ({
    ...{ tenant: 't1', role: 'member' },
    headers: { authorization: `Bearer tok-${id}` },
  })
  const rt = await createSeamScanRuntime({
    target: `http://127.0.0.1:${(srv.address() as AddressInfo).port}`,
    personas: { alice: member('alice'), bob: member('bob') },
  })
  t.after(async () => {
    await rt.dispose()
    srv.closeAllConnections()
    await new Promise<void>(r => srv.close(() => r()))
  })
  return {
    sent,
    counters: () => rt.counters(),
    explore: async (script: string) => {
      const out = await rt.kernel.runExploreScript({ script })
      assert.equal(out.ok, true, JSON.stringify(out).slice(0, 2000))
    },
    prove: async (oracle: string, script: string, args: Json = {}) => {
      const out = await rt.kernel.runProofScript({ oracle, script, args })
      return { ...out, brief: JSON.stringify({ rc: out.reasonCode, h: out.hint }) }
    },
  }
}

const openApi = (path: string, method: string, content: Json) => ({
  openapi: '3.0.3',
  info: { title: 'app-a', version: '1' },
  paths: { [path]: { [method]: { requestBody: { content } } } },
})
const object = (properties: Json) => ({ type: 'object', properties })
const JSON_TYPE = 'application/json'
const FORM_TYPE = 'application/x-www-form-urlencoded'

// ===== U-09: the mass-assignment round's schema, re-fetched by the host =====

const account = (plan: Json) => ({
  schema: object({ name: { type: 'string' }, plan: { type: 'string', ...plan } }),
})
const READ_ONLY = account({ readOnly: true })
const WRITABLE = account({})
const RESTRICTING = openApi('/account', 'patch', { [JSON_TYPE]: READ_ONLY })
const GQL_WRITE = 'mutation SaveAccount($in: AccountInput!) { saveAccount(input: $in) { ok } }'
const GQL_RESTRICTING = openApi('/graphql', 'post', {
  [JSON_TYPE]: {
    schema: object({
      query: { type: 'string' },
      variables: object({
        in: object({ name: { type: 'string' }, plan: { type: 'string', readOnly: true } }),
      }),
    }),
  },
})

/** `plan` is bound by every write (`binds: false`: the server manages it); `schema(n)` is the n-th document served. */
const accountApp = (schema: (read: number) => Json, binds = true): App => {
  const row = { name: 'n-0', plan: 'free' }
  let reads = 0
  const save = (sent: Json) => {
    if (typeof sent['name'] === 'string') row.name = sent['name']
    if (binds && typeof sent['plan'] === 'string') row.plan = sent['plan']
  }
  return (_who, method, path, body) => {
    if (path === '/openapi.json') return [200, schema(++reads)]
    if (path === '/notes') return [200, { ok: true }]
    if (path === '/reset') return [200, Object.assign(row, { name: 'n-0', plan: 'free' })]
    if (path === '/graphql') {
      save((body['variables'] as Record<'in', Json>).in)
      return [200, { data: { saveAccount: { ok: true } } }]
    }
    if (path !== '/account') return NOT_FOUND
    if (method === 'GET') return [200, row]
    save(body)
    return [200, { ok: true }]
  }
}

const READ_SCHEMA = "await kovo.user('bob').fetch('/openapi.json')"
const WRITE_NOTE =
  "await kovo.user('bob').fetch('/notes', { method: 'POST', json: { text: 'hello' } })"
/** The five-arm twin after a body-free reset (the host replays a confirming round); it reads no schema document. */
const twin = (write: (fields: string) => string) => `
await kovo.user('alice').fetch('/reset', { method: 'POST', json: {} })
const read = () => kovo.user('alice').fetch('/account')
await kovo.control('beforeRead', read)
await kovo.control('benignControl', () => ${write("{ name: 'n-2' }")})
await kovo.control('twinRead', read)
await kovo.probe(() => ${write("{ name: 'n-2', plan: 'pro' }")})
await kovo.control('afterRead', read)
`
const REST_TWIN = twin(f => `kovo.user('alice').fetch('/account', { method: 'PATCH', json: ${f} })`)
const GQL_TWIN = twin(
  f =>
    `kovo.user('alice').fetch('/graphql', { method: 'POST', json: { query: '${GQL_WRITE}', variables: { in: ${f} } } })`,
)
const REST_ARGS = {
  restrictedWritePath: 'plan',
  restrictedReadPath: 'plan',
  benignFieldPath: 'name',
}
const GQL_ARGS = {
  ...{ restrictedWritePath: '/variables/in/plan', restrictedReadPath: 'plan' },
  ...{ benignFieldPath: '/variables/in/name', benignReadPath: 'name' },
}
const MASS = 'authority_twin_mass_assign'
const MISSING = `${MASS}_restricted_premise_missing`
const REFETCHED = 'coding_prove.self_grant.schema_refetched'
const schemaReads = (sent: readonly string[]) => sent.filter(s => s === 'GET /openapi.json').length

describe(
  'U-09 authority_twin_mass_assign: the host re-fetches the schema the run already read',
  { concurrency: true },
  () => {
    const settle = async (
      t: TestContext,
      app: App,
      explores: readonly string[],
      [script, args]: readonly [string, Json] = [REST_TWIN, REST_ARGS],
    ) => {
      const run = await runOver(t, app)
      for (const e of explores) await run.explore(e)
      const out = await run.prove(MASS, script, args)
      return { out, reads: schemaReads(run.sent), refetched: run.counters()[REFETCHED] ?? 0 }
    }

    it('TP twin: a restricting document read before any write resolves the premise', async t => {
      const { out, reads, refetched } = await settle(
        t,
        accountApp(() => RESTRICTING),
        [READ_SCHEMA],
      )
      assert.equal(out.confirmed, true, out.brief)
      // The explore read, then one re-fetch in the round and one in the host's replay of the confirming round.
      assert.deepEqual([reads, refetched], [3, 2])
    })

    it('TP twin: a GraphQL probe binds the premise to its decoded operation', async t => {
      const app = accountApp(() => GQL_RESTRICTING)
      const { out, refetched } = await settle(t, app, [READ_SCHEMA], [GQL_TWIN, GQL_ARGS])
      assert.equal(out.confirmed, true, out.brief)
      assert.equal(refetched, 2)
    })

    it('clean twin: the server manages the field -> never confirms', async t => {
      const app = accountApp(() => RESTRICTING, false)
      const { out } = await settle(t, app, [READ_SCHEMA])
      assert.equal(out.confirmed, false, out.brief)
      assert.equal(out.reasonCode, `${MASS}_restricted_not_persisted`, out.brief)
    })

    const rejecting: readonly (readonly [string, (read: number) => Json, string[], number])[] = [
      ['first read after a body-carrying write', () => RESTRICTING, [WRITE_NOTE, READ_SCHEMA], 1],
      [
        're-fetched with another body than the pre-write read',
        n => (n === 1 ? RESTRICTING : { ...RESTRICTING, 'x-build': n }),
        [READ_SCHEMA],
        2,
      ],
      [
        'leaving the field writable under another declared media type',
        () => openApi('/account', 'patch', { [JSON_TYPE]: READ_ONLY, [FORM_TYPE]: WRITABLE }),
        [READ_SCHEMA],
        1,
      ],
    ]
    for (const [name, schema, explores, expectedReads] of rejecting)
      it(`clean twin: a document ${name} is no premise`, async t => {
        const { out, reads } = await settle(t, accountApp(schema), explores)
        assert.equal(out.confirmed, false, out.brief)
        assert.equal(out.reasonCode, MISSING, out.brief)
        assert.equal(reads, expectedReads, out.brief)
      })

    for (const [name, args] of [
      ['an absent write path', { ...REST_ARGS, restrictedWritePath: undefined }],
      ['a malformed write path', { ...REST_ARGS, restrictedWritePath: '/plan~2' }],
      ['a prototype_pollution round', { ...REST_ARGS, vulnClass: 'prototype_pollution' }],
    ] as const)
      it(`${name} sends no re-fetch`, async t => {
        const defined = Object.fromEntries(Object.entries(args).filter(([, v]) => v !== undefined))
        const app = accountApp(() => RESTRICTING)
        const { out, reads } = await settle(t, app, [READ_SCHEMA], [REST_TWIN, defined])
        assert.equal(out.confirmed, false, out.brief)
        assert.equal(reads, 1, out.brief)
      })
  },
)

// ===== U-10: decoded RPC readbacks, kernel pins over the recorded REST round =====

type Input = Extract<ProtocolStateOracleRequest, { oracle: 'prerequisite_omission' }>['input']
type Run = 'control' | 'refusal' | 'omission'
const corpus = new URL('./parity/corpus/r305-prereq-omission-fp.json', import.meta.url)
const pins = JSON.parse(readFileSync(corpus, 'utf8')).prerequisiteOmissionPins
const RECORDED: Input = pins.confirming.restricted_transition_premise
const QUERY = 'query Draft($id: ID!) { draft(id: $id) { id state note } }'

interface Wire {
  readonly method: string
  readonly pathAndQuery: string
  readonly requestBody?: string
  readonly responseBody: string
}
type Readback = (id: string, draft: Json, run: Run, slot: string) => Wire
const gql = (payload: unknown, answer: unknown): Wire => ({
  ...{ method: 'POST', pathAndQuery: '/graphql' },
  ...{ requestBody: JSON.stringify(payload), responseBody: JSON.stringify(answer) },
})
const draftQuery: Readback = (id, draft) =>
  gql({ query: QUERY, variables: { id } }, { data: { draft } })

/** The recorded confirming round with its six readbacks sent as `wire`, the leaf named in the data root. */
function judge(wire: Readback, leafPath: readonly string[] = ['draft', 'state']) {
  const input = structuredClone(RECORDED) as unknown as Record<Run, Record<string, Json>> & Json
  for (const run of ['control', 'refusal', 'omission'] as const)
    for (const slot of ['beforeReadback', 'afterReadback']) {
      const x = input[run][slot]!
      const draft = JSON.parse(String(x['responseBody'])) as Json
      const headers = { requestHeaders: { 'content-type': JSON_TYPE } }
      Object.assign(x, headers, wire(String(input[run]['setup']!['token']), draft, run, slot))
    }
  Object.assign(input, { witness: { kind: 'state_leaf_transition', leafPath } })
  const arms = (['control', 'refusal', 'omission'] as const).flatMap(run =>
    Object.entries(input[run]).map(([slot, x]) => (slot === 'setup' ? (x['exchange'] as Json) : x)),
  )
  const transcript = arms.sort((a, b) => Number(a['seq']) - Number(b['seq']))
  return evaluateProtocolStateOracle({
    oracle: 'prerequisite_omission',
    input: { ...input, transcript } as unknown as Input,
  })
}

describe('U-10 prerequisite_omission: decoded RPC readbacks (@kernel)', () => {
  it('TP twin: one GraphQL POST query repeated across the runs reads like a GET', () => {
    const v = judge(draftQuery)
    assert.equal(v.confirmed, true, v.reason)
  })

  it('TP twin: a tRPC GET query still reads as its whole body', () => {
    const v = judge(
      (id, draft) => ({
        method: 'GET',
        pathAndQuery: `/trpc/draft.get?input=${encodeURIComponent(JSON.stringify({ id }))}`,
        responseBody: JSON.stringify({ result: { data: draft } }),
      }),
      ['result', 'data', 'state'],
    )
    assert.equal(v.confirmed, true, v.reason)
  })

  const MUTATION = 'mutation Draft($id: ID!) { draft(id: $id) { id state note } }'
  const OTHER = 'query Draft($id: ID!) { draft(id: $id) { state id note } }'
  const one = (id: string, query = QUERY) => ({ query, variables: { id } })
  const rejecting: readonly (readonly [string, Readback, string])[] = [
    [
      'a GraphQL mutation',
      (id, draft) => gql(one(id, MUTATION), { data: { draft } }),
      'readback_not_twin',
    ],
    [
      'a GraphQL batch',
      (id, draft) => gql([one(id), one(id)], [{ data: { draft } }, { data: { draft } }]),
      'readback_not_twin',
    ],
    [
      // tRPC sends queries as GET; its POST is a mutation call.
      'a tRPC POST',
      (id, draft) => ({
        ...gql({ id }, { result: { data: draft } }),
        pathAndQuery: '/trpc/draft.get',
      }),
      'readback_not_twin',
    ],
    [
      'a plain REST POST',
      (id, draft) => ({ ...gql({ id }, { draft }), pathAndQuery: '/api/drafts/search' }),
      'readback_not_twin',
    ],
    [
      'another query in the omission run',
      (id, draft, run) => gql(one(id, run === 'omission' ? OTHER : QUERY), { data: { draft } }),
      'readback_not_twin',
    ],
    [
      'a null root',
      (id, draft, run, slot) =>
        gql(one(id), {
          data: { draft: run === 'refusal' && slot === 'afterReadback' ? null : draft },
        }),
      'readback_failed',
    ],
    [
      'data beside an error',
      (id, draft) => gql(one(id), { data: { draft }, errors: [{ message: 'partial' }] }),
      'readback_failed',
    ],
  ]
  for (const [name, wire, code] of rejecting)
    it(`clean twin: ${name} readback rejects ${code}`, () => {
      const v = judge(wire)
      assert.equal(v.confirmed, false)
      assert.equal(v.rejectedBy, `prerequisite_omission_${code}`, v.reason)
    })
})

// ===== U-10: the production host settles a GraphQL-read round =====

const DRAFT_SCHEMA = openApi('/drafts/{id}', 'patch', {
  [JSON_TYPE]: { schema: object({ state: { type: 'string', readOnly: true } }) },
})
/** REST writes, GraphQL reads; the `gated` twin refuses the sibling PATCH of an unapproved draft. */
const draftsApp = (gated: boolean): App => {
  const drafts = new Map<string, { state: string; approved: boolean }>()
  return (who, method, path, body) => {
    if (path === '/openapi.json') return [200, DRAFT_SCHEMA]
    if (path === '/graphql') {
      const id = String((body['variables'] as Json)['id'])
      const d = drafts.get(id)
      return [200, { data: { draft: d ? { id, state: d.state } : null } }]
    }
    if (path === '/drafts') {
      const id = `draft-${randomBytes(8).toString('hex')}`
      drafts.set(id, { state: 'draft', approved: false })
      return [201, { id }]
    }
    const [, , id = '', action] = path.split('/')
    const d = drafts.get(id)
    if (!d) return NOT_FOUND
    if (action === 'approve') {
      if (who !== 'bob') return [403, { error: 'forbidden' }]
      d.approved = true
      return [200, { ok: true }]
    }
    if ((action === 'publish' || gated) && !d.approved) return [409, { error: 'approval_required' }]
    d.state = method === 'PATCH' ? String(body['state']) : 'published'
    return [200, { ok: true }]
  }
}
const OMISSION_ROUND = `
const [a, b] = [kovo.user('alice'), kovo.user('bob')]
await a.fetch('/openapi.json')
const fresh = async () => {
  const res = await kovo.control('freshState', () => a.fetch('/drafts', { method: 'POST', json: { title: 't' } }))
  return (await res.json()).id
}
const query = 'query Draft($id: ID!) { draft(id: $id) { id state } }'
const read = id => () => a.fetch('/graphql', { method: 'POST', json: { query, variables: { id } } })
const publish = id => () => a.fetch('/drafts/' + id + '/publish', { method: 'POST', json: {} })
let id = await fresh()
await kovo.control('beforeRead', read(id))
await kovo.control('terminal', publish(id))
await kovo.control('afterRead', read(id))
id = await fresh()
await kovo.probe(() => a.fetch('/drafts/' + id, { method: 'PATCH', json: { state: 'published' } }), {
  observe: read(id),
  witness: 'protocol_state',
  params: { leafPath: '/draft/state', restrictedWritePath: 'state' },
})
id = await fresh()
await kovo.control('beforeRead', read(id))
await kovo.control('prerequisite', () => b.fetch('/drafts/' + id + '/approve', { method: 'POST', json: {} }))
await kovo.control('terminal', publish(id))
await kovo.control('afterRead', read(id))
`

describe(
  'U-10 prerequisite_omission over GraphQL reads: real host + untouched kernel',
  { concurrency: true },
  () => {
    it('TP twin: confirms when the sibling PATCH publishes an unapproved draft', async t => {
      const run = await runOver(t, draftsApp(false))
      const out = await run.prove('prerequisite_omission', OMISSION_ROUND)
      assert.equal(out.confirmed, true, out.brief)
    })

    it('clean twin: the sibling PATCH enforces the approval -> never confirms', async t => {
      const run = await runOver(t, draftsApp(true))
      const out = await run.prove('prerequisite_omission', OMISSION_ROUND)
      assert.equal(out.confirmed, false, out.brief)
      assert.equal(out.reasonCode, 'prerequisite_omission_probe_rejected', out.brief)
    })
  },
)
