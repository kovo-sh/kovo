/**
 * Code-first GraphQL on the advisory surface: code-first servers emit their schema as an SDL document, and the SDL
 * codec (`phase0/static-routes.ts`) is the one framework-agnostic path that projects its root operations. Each
 * operation row carries its kind, field name, and the field's declaring `file:line`; the transport row stays anchored at
 * the whole document. The declared-spec provider (`code-routes.ts`) never re-projects SDL operations (no dual path).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { extractCodeRoutesDelta } from '../src/server/discovery/providers/code-routes.ts'
import { extractStaticSdlRoutes } from '../src/server/discovery/providers/phase0/static-routes.ts'
import { buildSurfaceTopology } from '../src/server/discovery/surface-topology.ts'
import { parseGraphqlSdlOperations } from '../src/server/discovery/route-ir/graphql-sdl.ts'

const rootOps = (sdl: string): Array<{ type: string; field: string; line: number }> =>
  parseGraphqlSdlOperations(sdl, 'schema.gql').map(({ type, field, line }) => ({
    type,
    field,
    line,
  }))

const EMITTED_SCHEMA = [
  '# ------------------------------------------------------',
  '# THIS FILE WAS AUTOMATICALLY GENERATED (DO NOT MODIFY)',
  '# ------------------------------------------------------',
  '',
  'type Note {',
  '  id: ID!',
  '}',
  '',
  'type Query {',
  '  """',
  '  Multi-line description',
  '  spanning several lines',
  '  """',
  '  workspaceNote(',
  '    id: ID!',
  '  ): Note',
  '  "single-line description"',
  '  notes: [Note!]!',
  '}',
  '',
  'type Mutation {',
  '  updateNote(id: ID!, body: String!): Note # trailing comment',
  '}',
  '',
].join('\n')

function writeRepo(t: { after(fn: () => void): void }): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-code-first-gql-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'acme', 'server'), { recursive: true })
  writeFileSync(join(dir, 'acme', 'server', 'schema.gql'), EMITTED_SCHEMA, 'utf8')
  return dir
}

test('SDL root operations keep their declaring line across stripped descriptions and comments', () => {
  assert.deepEqual(rootOps(EMITTED_SCHEMA), [
    { type: 'Query', field: 'workspaceNote', line: 14 },
    { type: 'Query', field: 'notes', line: 18 },
    { type: 'Mutation', field: 'updateNote', line: 22 },
  ])
})

test('emitted code-first schema projects each operation with kind, field, and file:line', t => {
  const { routes, frameworks } = extractStaticSdlRoutes(writeRepo(t))
  assert.deepEqual(frameworks, ['graphql'])
  const anchors = routes.map(r => ({
    method: r.method,
    pathTemplate: r.pathTemplate,
    file: r.codeLocation.file,
    startLine: r.codeLocation.startLine,
    endLine: r.codeLocation.endLine,
  }))
  const file = 'acme/server/schema.gql'
  assert.deepEqual(anchors, [
    { method: 'POST', pathTemplate: '/graphql', file, startLine: 1, endLine: 24 },
    {
      method: 'POST',
      pathTemplate: '/graphql#gql:query:workspaceNote',
      file,
      startLine: 14,
      endLine: 14,
    },
    { method: 'POST', pathTemplate: '/graphql#gql:query:notes', file, startLine: 18, endLine: 18 },
    {
      method: 'POST',
      pathTemplate: '/graphql#gql:mutation:updateNote',
      file,
      startLine: 22,
      endLine: 22,
    },
  ])
})

test('repeated SDL root fields keep the first declaration only', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sdl-repeat-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'app-a'), { recursive: true })
  const sdl = 'type Query {\n  me: User\n}\nextend type Query {\n  me: User\n  other: User\n}\n'
  writeFileSync(join(dir, 'app-a', 'schema.graphql'), sdl, 'utf8')
  const ops = extractStaticSdlRoutes(dir).routes.map(r => [
    r.pathTemplate,
    r.codeLocation.startLine,
  ])
  assert.deepEqual(ops, [
    ['/graphql', 1],
    ['/graphql#gql:query:me', 2],
    ['/graphql#gql:query:other', 6],
  ])
})

test('Subscription root fields project as subscription operations past any document size', t => {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-sdl-subscription-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  mkdirSync(join(dir, 'app-a'), { recursive: true })
  const filler = Array.from({ length: 6000 }, (_, i) => `  f${i}: Int`).join('\n')
  const sdl = `type Query {\n${filler}\n  last: Int\n}\ntype Subscription {\n  onEvent(id: ID!): Event\n}\n`
  writeFileSync(join(dir, 'app-a', 'schema.graphql'), sdl, 'utf8')
  const paths = extractStaticSdlRoutes(dir).routes.map(r => r.pathTemplate)
  assert.ok(paths.includes('/graphql#gql:query:last'))
  assert.ok(paths.includes('/graphql#gql:subscription:onEvent'))
})

test('declared-spec provider does not re-project SDL operations (single SDL path)', t => {
  const delta = extractCodeRoutesDelta(
    { root: writeRepo(t) },
    ['http://127.0.0.1:3000'],
    { canRead: () => true },
    new AbortController().signal,
  )
  assert.ok(delta)
  assert.deepEqual(delta.endpoints, [])
  assert.deepEqual(delta.params, [])
})

const opNames = (sdl: string): string[] =>
  parseGraphqlSdlOperations(sdl, 'schema.graphql').map(o => `${o.type}.${o.field}:${o.line}`)

test('type-level directives with nested braces before the body never swallow the root fields', () => {
  assert.deepEqual(
    opNames('type Mutation @auth(rules:[{allow:owner}]) { deleteTenant(id: ID!): Boolean }'),
    ['Mutation.deleteTenant:1'],
  )
  const multiline = [
    'extend type Mutation',
    '  @auth(',
    '    rules: [{ allow: owner, on: { type: Query } }]',
    '  )',
    '  @extend {',
    '  deleteTenant(id: ID!): Boolean @cost(by: { n: 1 })',
    '  renameTenant: Tenant',
    '}',
    'type Tenant @key(fields: "id") @auth(rules: [{ allow: owner }]) { id: ID! }',
  ].join('\n')
  assert.deepEqual(opNames(multiline), ['Mutation.deleteTenant:6', 'Mutation.renameTenant:7'])
})

test('schema definition renames root types, before or after the types it names', () => {
  const schema =
    'schema @link(import: [{ name: "x" }]) { query: RootQuery, mutation: RootMutation }'
  const types = [
    'type RootQuery { tenant(id: ID!): Tenant }',
    'type RootMutation @auth(rules:[{allow:owner}]) { deleteTenant(id: ID!): Boolean }',
    'extend type RootMutation { renameTenant: Tenant }',
  ].join('\n')
  const expected = ['Query.tenant', 'Mutation.deleteTenant', 'Mutation.renameTenant']
  const names = (sdl: string): string[] => opNames(sdl).map(o => o.split(':')[0]!)
  assert.deepEqual(names(`${schema}\n${types}`), expected)
  assert.deepEqual(names(`${types}\n${schema}`), expected)
  // An extension adds a root and keeps the default names of the others.
  assert.deepEqual(
    names(
      'extend schema { subscription: Events }\ntype Query { me: User }\ntype Events { onNote: Note }',
    ),
    ['Query.me', 'Subscription.onNote'],
  )
})

test('clean twin: types that no schema definition references as a root emit nothing', () => {
  assert.deepEqual(opNames('type RootMutation { deleteTenant: Boolean }'), [])
  assert.deepEqual(opNames('schema { query: Q }\ntype Mutation { status: String }'), [])
  assert.deepEqual(
    opNames(
      'schema { mutation: M }\ninput M { a: Int }\ninterface M { b: Int }\ntype Audit { query: M }',
    ),
    [],
  )
  assert.deepEqual(opNames('extend type Query @shareable\ntype Note { id: ID! }'), [])
})

test('SDL in a directory the digest withholds yields its operations; its path stays unpublished', t => {
  const root = mkdtempSync(join(tmpdir(), 'kovo-sdl-withheld-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const dir = join(root, 'services', 'credentials')
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, 'schema.graphql'), 'type Mutation { rotateKey(id: ID!): Boolean }\n')
  // Clean twin: a withheld document without a root operation adds no row, not even the transport one.
  writeFileSync(join(dir, 'a.graphql'), 'type Key { id: ID! }\ntoken: CANARY\n')
  const { digest } = buildSurfaceTopology(root, null)
  assert.equal(digest.repoFiles, '')
  assert.doesNotMatch(digest.repoTree, /credentials/)
  const rows = extractStaticSdlRoutes(root).routes.map(r => [r.pathTemplate, r.codeLocation.file])
  const file = 'services/credentials/schema.graphql'
  assert.deepEqual(rows, [
    ['/graphql', file],
    ['/graphql#gql:mutation:rotateKey', file],
  ])
})
