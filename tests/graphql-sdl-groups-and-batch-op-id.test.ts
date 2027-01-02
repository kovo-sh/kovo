/**
 * One GraphQL schema split over files, and the wire facts that place it (Rung 1, hermetic, `$0`): the documents of a repo
 * are read as the schemas they make up, the opId the request codec writes is read back, and only an executed field or an
 * answered introspection query binds a schema to a path. Hops come from the real tap (`routeHopOf`) over real request and
 * response bytes. No internal mock.
 */
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  isValidGraphqlUserFieldName,
  parseGraphqlIntrospectionOperations,
} from '../src/server/discovery/route-ir/graphql-introspection.ts'
import { groupSdlDocuments } from '../src/server/discovery/route-ir/graphql-sdl-groups.ts'
import { buildSurfaceTopology } from '../src/server/discovery/surface-topology.ts'
import {
  declaredGraphqlRowsOf,
  planeDeclaredGraphqlOf,
  writeDeclaredGraphqlDoc,
} from '../src/server/engine/coding-swarm/declared-graphql-surface.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { routeHopOf } from '../src/server/engine/coding-swarm/swarm-hop-tap.ts'
import { buildSessionStaticSurface } from '../src/server/orchestration/session-static-surface.ts'
import { readGraphqlOpId } from '../src/server/protocol/graphql-op-id.ts'
import { decodeProtocolRequest } from '../src/server/protocol/operation-ir.ts'
import { rootCaller } from './helpers/route-hops.ts'

const TARGET = 'http://app-a.test'
type Files = Readonly<Record<string, string>>

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sdl-groups-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function repo(t: TestContext, files: Files): string {
  const root = tmp(t)
  for (const [rel, body] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true })
    writeFileSync(join(root, rel), body)
  }
  return root
}

const group = (files: Files) =>
  groupSdlDocuments(Object.entries(files).map(([rel, code]) => ({ rel, code })))
const fieldsOf = (files: Files): string[] =>
  group(files).operations.map(o => `${o.schemaGroup} ${o.type}.${o.field}(${o.args.join()})`)
const groupingOf = (files: Files, rel: string) => group(files).groupings.get(rel)

const requestOf = (body: unknown) => ({
  method: 'POST',
  headers: { 'content-type': 'application/json' },
  body: JSON.stringify(body),
})
const decoded = (path: string, body: unknown) =>
  decodeProtocolRequest({ origin: TARGET, path, ...requestOf(body) })

describe('readGraphqlOpId reads back what the request codec writes', () => {
  const reading = (body: unknown) => readGraphqlOpId(decoded('/graphql', body).opId)
  const me = { kind: 'root_fields', opType: 'query', fields: ['me'] } as const

  test('single, persisted, truncated and batched requests', () => {
    assert.deepEqual(reading({ query: 'mutation { b a: pay }' }), {
      kind: 'single',
      call: { kind: 'root_fields', opType: 'mutation', fields: ['b', 'pay'] },
    })
    const persisted = { extensions: { persistedQuery: { sha256Hash: 'a|b,c:d]' } } }
    assert.deepEqual(reading(persisted), { kind: 'single', call: { kind: 'persisted' } })
    const ambiguous = { query: 'query A { me } query B { me }' }
    assert.deepEqual(reading(ambiguous), { kind: 'single', call: { kind: 'truncated' } })
    assert.deepEqual(reading([{ query: '{ me }' }, persisted, ambiguous]), {
      kind: 'batch',
      calls: [me, { kind: 'persisted' }, { kind: 'truncated' }],
    })
  })

  test('CE-5: a batch the codec cut short reads as no call at all', () => {
    const many = Array.from({ length: 2_000 }, () => ({ query: '{ me }' }))
    assert.deepEqual(reading(many), { kind: 'batch_overflow' })
  })

  test('a REST key is not GraphQL, and a spelling the codec never writes is malformed', () => {
    assert.deepEqual(readGraphqlOpId('POST /graphql'), { kind: 'not_graphql' })
    assert.deepEqual(readGraphqlOpId(''), { kind: 'not_graphql' })
    for (const opId of [
      'gql:',
      'gql:query',
      'gql:query:',
      'gql:query:me,',
      'gql:query:a b',
      'gql:query:me:x',
      'gql:persisted:',
      'gql:batch:[]',
      'gql:batch:[gql:query:me',
      'gql:batch:[gql:query:me|x]',
    ])
      assert.deepEqual(readGraphqlOpId(opId), { kind: 'malformed' }, opId)
  })
})

describe('the documents of one schema are read together', () => {
  test('modules that extend a root type join the enclosing schema and see its inputs', () => {
    const files = {
      'api/schema.graphql': 'type Query\ntype Mutation { ping: Boolean }\ninput Page { size: Int }',
      'api/orders/orders.graphql':
        'extend type Query { orders(page: Page, by: OrderFilter): [Order] }\ntype Order { id: ID }',
      'api/orders/inputs.graphql': 'input OrderFilter { ownerId: ID }',
    }
    assert.deepEqual(fieldsOf(files), [
      'sdl-1 Mutation.ping()',
      'sdl-1 Query.orders(page,by,page.size,by.ownerId)',
    ])
    assert.equal(groupingOf(files, 'api/orders/orders.graphql')?.kind, 'grouped')
    assert.deepEqual(groupingOf(files, 'api/orders/inputs.graphql'), { kind: 'no_root_operations' })
  })

  test('a schema block takes the file that defines its root, and its extensions follow', () => {
    const files = {
      'api/schema.graphql': 'schema { query: RootQuery }',
      'api/types/root.graphql': 'type RootQuery { me: User }',
      'api/types/more.graphql': 'extend type RootQuery { audit: [Row] }',
    }
    assert.deepEqual(fieldsOf(files), ['sdl-1 Query.me()', 'sdl-1 Query.audit()'])
    assert.equal(group(files).conflictCount, 0)
  })

  test('a root type of its own name is found anywhere in the repo, but only when it is the only one', () => {
    const files = {
      'config/main.graphql': 'schema { query: RootQuery }',
      'lib/root.graphql': 'type RootQuery { me: User }',
    }
    assert.deepEqual(fieldsOf(files), ['sdl-1 Query.me()'])
    const two = { ...files, 'old/root.graphql': 'type RootQuery { me: User }' }
    assert.deepEqual([fieldsOf(two), group(two).conflictCount], [[], 1])
    const defaults = {
      'config/main.graphql': 'schema { query: Query }',
      'lib/root.graphql': 'type Query { me: User }',
    }
    assert.deepEqual(groupingOf(defaults, 'lib/root.graphql'), {
      ...{ kind: 'standalone', group: 'sdl-1', reason: 'sole_document' },
    })
  })

  test('root types of one directory are one schema; two that clash stay apart and are counted', () => {
    const split = {
      'gql/query.graphql': 'scalar Date\ntype Query { me: User }',
      'gql/mutation.graphql': 'scalar Date\ntype Mutation { pay: Boolean }',
    }
    assert.deepEqual(fieldsOf(split), ['sdl-1 Query.me()', 'sdl-1 Mutation.pay()'])
    const clash = { ...split, 'gql/other.graphql': 'type Query { posts: [Post] }' }
    assert.deepEqual(
      group(clash).operations.map(o => o.schemaGroup),
      ['sdl-1', 'sdl-2', 'sdl-3'],
    )
    assert.equal(group(clash).conflictCount, 1)
    assert.deepEqual(groupingOf(clash, 'gql/mutation.graphql'), {
      ...{ kind: 'standalone', group: 'sdl-2', reason: 'conflicting_definitions' },
    })
    const blocks = {
      'gql/a.graphql': 'schema { query: A }\ntype A { me: User }',
      'gql/b.graphql': 'schema { query: B }\ntype B { me: User }',
    }
    assert.deepEqual(fieldsOf(blocks), ['sdl-1 Query.me()', 'sdl-2 Query.me()'])
  })

  test('two modules that define one field twice both stay apart, in either order', () => {
    const files = {
      'schema.graphql': 'type Query { me: User }',
      'a/x.graphql': 'extend type Query { posts: [Post] }',
      'b/y.graphql': 'extend type Query { posts: [Post] }',
      'c/z.graphql': 'extend type Query { audit: [Row] }',
    }
    const reversed = Object.fromEntries(Object.entries(files).toReversed())
    for (const order of [files, reversed])
      assert.deepEqual(
        Object.keys(files).map(rel => groupingOf(order, rel)?.kind),
        ['grouped', 'standalone', 'standalone', 'grouped'],
      )
  })

  test('CE-8: services sharing a scalar and input file stay separate schemas', () => {
    const service = 'type Query { me: User health(by: Range): Boolean }'
    const files = {
      'common/scalars.graphql': 'scalar Date\ninput Range { from: Date }',
      'services/a/schema.graphql': service,
      'services/b/schema.graphql': service,
    }
    assert.deepEqual(fieldsOf(files), [
      'sdl-1 Query.me()',
      'sdl-1 Query.health(by,by.from)',
      'sdl-2 Query.me()',
      'sdl-2 Query.health(by,by.from)',
    ])
  })
})

function session(t: TestContext, repoDir: string) {
  const plane = tmp(t)
  const exchangesDir = join(tmp(t), 'exchanges')
  mkdirSync(exchangesDir)
  const counts = new Map<string, number>()
  const adapter = new RunSurfaceAdapter({
    target: TARGET,
    ledger: new RunSurfaceLedger(),
    counter: (name, delta = 1) => void counts.set(name, (counts.get(name) ?? 0) + delta),
    personas: [{ id: 'mia', authenticated: true }],
    onAnomaly: () => {},
  })
  const declared = declaredGraphqlRowsOf(repoDir, buildSurfaceTopology(repoDir, null))
  writeDeclaredGraphqlDoc(declared.rows, plane)
  adapter.seedDeclaredGraphql(planeDeclaredGraphqlOf(plane))
  let n = 0
  /** One explore round of one request, through the tap, the round fold and the served-document fold. */
  const post = (path: string, request: unknown, answer: unknown): void => {
    const exchangeId = `ex-${(n += 1)}`
    const responseBody = JSON.stringify(answer)
    const bodyDigest = createHash('sha256').update(responseBody).digest('hex')
    const bump = (name: string) => assert.fail(name)
    const hop = routeHopOf(
      {
        requestAuth: 'unattested',
        anonymousCarriers: null,
        persona: 'mia',
        req: {
          ...{ url: `${TARGET}${path}`, ...requestOf(request), caller: rootCaller() },
          round: { kind: 'no_round', reason: 'test' },
          routeStamp: { round: 0, wireRoute: path },
        },
        ...{ proveHop: true, status: 200, responseHeaders: {}, pageUrl: `${TARGET}${path}` },
        ...{ responseBody, exchangeId, servedIdParamsOf: () => [] },
        operationKeyOf: () => decoded(path, request).operationKey,
      },
      bump,
    )
    assert.ok(hop)
    adapter.recordHop(hop)
    writeFileSync(join(exchangesDir, `${exchangeId}.body`), responseBody)
    const exchanges = [
      {
        ...{ exchangeId, persona: 'mia', method: 'POST', path, status: 200, preview: '' },
        universe: { kind: 'canonical' as const },
        ...{ bytes: responseBody.length, bodyDigest, foreignCanaryHits: [] },
        archive: {
          ...{ origin: TARGET, contentType: 'application/json', bodyTruncated: false, bodyDigest },
          ...{ artifact: `/x/${exchangeId}.body`, meta: `/x/${exchangeId}.meta.json` },
          bodyBytes: responseBody.length,
        },
      },
    ]
    adapter.foldExplore({ workerId: 'w1', roundId: exchangeId, exchanges, personaCount: 1, plane })
    adapter.foldServedSpecs({ exchanges, exchangesDir, plane })
  }
  const unplaced = () =>
    adapter.coverage().unplaced_graphql_operations.map(o => `${o.declaringFile} ${o.field}`)
  const ops = () => adapter.coverage().operations.map(o => o.op)
  return { adapter, plane, counts, declared, post, unplaced, ops }
}

const SPLIT = {
  'a/schema.graphql': 'type Query { me: User }\ninput NoteInput { ownerId: ID }',
  'a/notes/notes.graphql': 'extend type Mutation { addNote(input: NoteInput): Note }',
  'b/schema.graphql': 'type Query { me: User audit: [Row] }',
}

describe('an executed field binds the whole schema to its path', () => {
  test('TP: one answered field places the fields of every file of its schema', t => {
    const s = session(t, repo(t, SPLIT))
    s.post('/a', { query: 'mutation { made: addNote { id } }' }, { data: { made: { id: '1' } } })
    assert.deepEqual(s.unplaced(), ['b/schema.graphql me', 'b/schema.graphql audit'])
    assert.ok(s.ops().includes('POST /a#gql:query:me'))
    assert.equal(s.counts.get('route_ledger.graphql_operations_placed'), 2)
  })

  test('TP: a typed refusal names the field it ran', t => {
    const s = session(t, repo(t, SPLIT))
    const errors = [{ message: 'no', path: ['audit'], extensions: { code: 'FORBIDDEN' } }]
    s.post('/b', { query: '{ audit { id } }' }, { data: null, errors })
    assert.deepEqual(s.unplaced(), ['a/notes/notes.graphql addNote', 'a/schema.graphql me'])
  })

  test('CE-7: a 200 that refuses the field, or is no GraphQL response, binds nothing', t => {
    const s = session(t, repo(t, SPLIT))
    const query = { query: '{ audit { id } }' }
    const refused = { errors: [{ message: 'Cannot query field "audit" on type "Query".' }] }
    s.post('/a', query, refused)
    s.post('/a', query, { data: null, ...refused })
    s.post('/a', query, { ok: true, data: { audit: [] } })
    s.post('/a', query, [{ data: { audit: [] } }])
    assert.equal(s.unplaced().length, 4)
    s.post('/b', query, { data: { audit: [] } })
    assert.equal(s.unplaced().length, 2)
  })

  test('CE-5: a mixed batch places its readable slot; an overflowing one places nothing', t => {
    const s = session(t, repo(t, SPLIT))
    const audit = { query: '{ audit { id } }' }
    const persisted = { extensions: { persistedQuery: { sha256Hash: 'abc' } } }
    const many = Array.from({ length: 2_000 }, () => audit)
    s.post(
      '/b',
      many,
      many.map(() => ({ data: { audit: [] } })),
    )
    assert.equal(s.unplaced().length, 4)
    s.post('/b', [audit, persisted], [{ data: { audit: [] } }, { data: { x: 1 } }])
    assert.deepEqual(s.unplaced(), ['a/notes/notes.graphql addNote', 'a/schema.graphql me'])
  })

  test('CE-8: identical services never bind through a field both declare', t => {
    const same = 'type Query { me: User health: Boolean }'
    const s = session(
      t,
      repo(t, {
        'common/scalars.graphql': 'scalar Date',
        'services/a/schema.graphql': same,
        'services/b/schema.graphql': same,
      }),
    )
    s.post('/a', { query: '{ me { id } health }' }, { data: { me: null, health: true } })
    assert.equal(s.unplaced().length, 4)
  })
})

const field = (name: string) => ({ name, args: [] })
const schemaOf = (query: readonly string[], mutation: readonly string[] = []) => ({
  data: {
    __schema: {
      types: [
        { kind: 'OBJECT', name: 'Query', fields: query.map(field) },
        { kind: 'OBJECT', name: 'Mutation', fields: mutation.map(field) },
      ],
    },
  },
})
const INTROSPECT = { query: '{ __schema { types { name } } }' }

describe('an introspection answer', () => {
  test('TP: places the repo schema it holds in full, each field counted once', t => {
    const s = session(t, repo(t, SPLIT))
    s.post('/a', INTROSPECT, schemaOf(['me', 'extra'], ['addNote']))
    assert.deepEqual(s.unplaced(), ['b/schema.graphql me', 'b/schema.graphql audit'])
    const placed = s.adapter.coverage().operations.filter(o => !o.op.endsWith(':__schema'))
    assert.deepEqual(placed.map(o => [o.op, o.sources.toSorted()]).toSorted(), [
      ['POST /a#gql:mutation:addNote', ['declared_spec', 'served_spec']],
      ['POST /a#gql:query:extra', ['served_spec']],
      ['POST /a#gql:query:me', ['declared_spec', 'served_spec']],
    ])
  })

  test('a batched answer is read; one that lacks a declared field, or fits two schemas, binds none', t => {
    const same = 'type Query { me: User }'
    const s = session(t, repo(t, { ...SPLIT, 'c/s.graphql': same, 'd/s.graphql': same }))
    s.post('/x', [INTROSPECT], [schemaOf(['me'])])
    assert.ok(s.ops().includes('POST /x#gql:query:me'))
    assert.equal(s.unplaced().length, 6)
  })

  test('CE-4: hostile names are dropped, and a REST echo of a schema places nothing', t => {
    const hostile = ['a#b', 'a|b', 'a\nb', '', '1a', '__proto__', '__schema', '__typename', 'é']
    for (const name of hostile) assert.equal(isValidGraphqlUserFieldName(name), false, name)
    assert.deepEqual(parseGraphqlIntrospectionOperations(schemaOf([...hostile, 'ok_1'])), [
      { opType: 'query', field: 'ok_1', args: [], paramRead: 'whole' },
    ])
    const s = session(t, repo(t, SPLIT))
    s.post('/api/echo', { text: 'x' }, schemaOf(['me'], ['addNote']))
    s.post('/api/gql', { query: '{ me { id } }' }, schemaOf(['me'], ['addNote']))
    assert.deepEqual(s.ops().toSorted(), ['POST /api/echo', 'POST /api/gql#gql:query:me'])
    assert.equal(s.counts.get('route_ledger.introspection_unplaced'), 2)
    assert.equal(s.unplaced().length, 4)
  })
})

describe('what the run keeps', () => {
  test('rows survive the plane, and a withheld document completes a schema without being named', t => {
    const root = repo(t, {
      ...SPLIT,
      'a/credentials/keys.graphql':
        'extend type Mutation { rotateKey: Boolean }\ninput KeyInput { ownerId: ID }',
      'a/credentials/inputs.graphql': 'input AuditFilter { actorId: ID }',
      'b/more.graphql': 'extend type Query { log(by: AuditFilter): [Row] }',
    })
    const s = session(t, root)
    assert.equal(s.declared.withheldDocuments, 1)
    assert.deepEqual(planeDeclaredGraphqlOf(s.plane), s.declared.rows)
    assert.doesNotMatch(JSON.stringify(s.declared.rows), /credentials|rotateKey/)
    assert.deepEqual(
      s.declared.rows.map(r => [r.schemaGroup, r.opType, r.field, r.args, r.declaringFile, r.line]),
      [
        ['sdl-1', 'mutation', 'addNote', ['input', 'input.ownerId'], 'a/notes/notes.graphql', 1],
        ['sdl-1', 'query', 'me', [], 'a/schema.graphql', 1],
        ['sdl-2', 'query', 'log', ['by', 'by.actorId'], 'b/more.graphql', 1],
        ['sdl-2', 'query', 'me', [], 'b/schema.graphql', 1],
        ['sdl-2', 'query', 'audit', [], 'b/schema.graphql', 1],
      ],
    )
  })

  test('the session surface counts roots and input arguments declared in other files', t => {
    const files = {
      'schema.graphql': 'schema { mutation: RootMutation }',
      'types/root.graphql': 'type RootMutation { pay(input: PayInput!): Boolean }',
      'types/inputs.graphql': 'input PayInput { accountId: ID }',
    }
    const events: Record<string, unknown>[] = []
    buildSessionStaticSurface({
      graph: {
        signal: new AbortController().signal,
        storage: {
          event: (_run: string, _kind: string, _text: string, d: object) => events.push({ ...d }),
        },
      },
      run: { id: 'run-sdl-groups' },
      assignmentId: 'asg-1',
      repoDir: repo(t, files),
      mountedRepos: ['acme/app-a'],
      deadlineMs: Date.now() + 60_000,
    } as unknown as Parameters<typeof buildSessionStaticSurface>[0])
    assert.deepEqual(group(files).operations, [
      {
        ...{ type: 'Mutation', field: 'pay', args: ['input', 'input.accountId'] },
        ...{ file: 'types/root.graphql', line: 1, schemaGroup: 'sdl-1' },
      },
    ])
    assert.equal(events.at(-1)?.['sdlOperations'], 1)
    assert.equal(events.at(-1)?.['sdlGroupingConflicts'], 0)
  })
})
