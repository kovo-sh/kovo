/**
 * Declared nested parameters reach the worker's shared plane: a repo's OpenAPI body keys and GraphQL SDL arguments are
 * written by the production seed (`createSeamSurface().seedSharedPlane`) and read back from `openapi-routes.jsonl` and
 * `graphql-operations.jsonl`. Recursive and shared types end by structure, each expanded once per operation.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import {
  declaredBodyFieldPaths,
  declaredBodySlots,
} from '../src/server/discovery/graph/world-graph-openapi-body.ts'
import { readDeclaredSpecDocument } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { parseGraphqlSdlOperations } from '../src/server/discovery/route-ir/graphql-sdl.ts'
import { planeDeclaredGraphqlOf } from '../src/server/engine/coding-swarm/declared-graphql-surface.ts'
import {
  createSeamSurface,
  planeOpenapiRoutesOf,
} from '../src/server/engine/coding-swarm/seam-surface.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'

const STRING = { type: 'string' }
const object = (properties: Record<string, unknown>) => ({ type: 'object', properties })
const listOf = (items: unknown) => ({ type: 'array', items })
const ref = (name: string) => ({ $ref: `#/components/schemas/${name}` })
const json = (schema: unknown) => ({ 'application/json': { schema } })

function specOf(content: Record<string, unknown>, schemas: Record<string, unknown> = {}) {
  return {
    openapi: '3.1.0',
    paths: { '/members': { post: { requestBody: { content } } } },
    components: { schemas },
  }
}

const bodiesOf = (content: Record<string, unknown>, schemas: Record<string, unknown> = {}) =>
  readDeclaredSpecDocument(specOf(content, schemas), { kind: 'single_document' }).operations[0]!
    .bodies

const pathsOf = (schema: unknown, schemas: Record<string, unknown> = {}): string[] =>
  declaredBodyFieldPaths(bodiesOf(json(schema), schemas)).map(slot => slot.name)

const argsOf = (sdl: string): (readonly string[])[] =>
  parseGraphqlSdlOperations(sdl, 'schema.graphql').map(op => op.args)

function tmp(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-dj2-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

describe('nested OpenAPI body paths', () => {
  test('objects and arrays of objects nest, each media type at its own location', () => {
    const schema = object({
      name: STRING,
      profile: object({ tier: STRING }),
      members: listOf(object({ roleId: STRING })),
    })
    const bodies = bodiesOf({
      ...json(schema),
      'multipart/form-data': { schema: object({ meta: schema }) },
    })
    const nested = ['name', 'profile', 'members', 'profile.tier', 'members.roleId']
    assert.deepEqual(declaredBodyFieldPaths(bodies), [
      ...nested.map(name => ({ name, location: 'json' })),
      ...['meta', ...nested.map(name => `meta.${name}`)].map(name => ({ name, location: 'form' })),
    ])
    assert.deepEqual(
      declaredBodySlots(bodies).map(slot => slot.name),
      ['name', 'profile', 'members', 'meta'],
      'the top-level reader is unchanged',
    )
  })

  test('a top-level array of objects yields its item paths', () => {
    const item = object({ roleId: STRING, profile: object({ tier: STRING }) })
    assert.deepEqual(pathsOf(listOf(item)), ['roleId', 'profile', 'profile.tier'])
  })

  test('a self-recursive schema lists its own key once, behind a list or a nullable wrapper', () => {
    const Node = object({
      name: STRING,
      children: listOf(ref('Node')),
      parent: { anyOf: [ref('Node'), { type: 'null' }] },
    })
    assert.deepEqual(pathsOf(ref('Node'), { Node }), ['name', 'children', 'parent'])
  })

  test('a base schema shared through allOf still shows below another key', () => {
    const Base = object({ id: STRING })
    const Profile = { allOf: [ref('Base'), object({ tier: STRING })] }
    const root = { allOf: [ref('Base'), object({ profile: ref('Profile') })] }
    assert.deepEqual(pathsOf(root, { Base, Profile }), [
      'id',
      'profile',
      'profile.id',
      'profile.tier',
    ])
  })

  test('schemas that all refer to each other are each expanded once', () => {
    const names = Array.from({ length: 24 }, (_, i) => `T${i}`)
    const mesh = object(Object.fromEntries(names.map(n => [n, ref(n)])))
    const schemas = Object.fromEntries(names.map(n => [n, structuredClone(mesh)]))
    // 24 schemas of 24 keys: T0 at the root, then each other schema below its first mention.
    assert.equal(pathsOf(ref('T0'), schemas).length, 24 * 24)
  })
})

describe('GraphQL SDL arguments', () => {
  test('defaults, lists, directives, comments and descriptions never add or hide an argument', () => {
    const sdl = [
      'type Query {',
      '  me: User',
      '  notes(',
      '    "how many (at most)" first: Int = 10 @deprecated(reason: "x")',
      '    order: Order = ASC, tags: [String!]! = ["a"] # trailing: Comment',
      '    where: [NoteFilter!] = [{ mine: true }]',
      '  ): [Note!]! @cost(by: 2)',
      '  last(id: ID!): Note',
      '}',
      'input NoteFilter @tag(name: "n") { mine: Boolean = true, ownerId: ID }',
      'extend input NoteFilter { visibility: Visibility }',
    ].join('\n')
    assert.deepEqual(argsOf(sdl), [
      [],
      ['first', 'order', 'tags', 'where', 'where.mine', 'where.ownerId', 'where.visibility'],
      ['id'],
    ])
  })

  test('a filter DAG over and / or / not and shared relations stays bounded by its types', () => {
    const names = Array.from({ length: 24 }, (_, i) => `T${i}`)
    const relations = names.map(n => `${n}: ${n}WhereInput`).join(' ')
    const inputs = names.map(
      n =>
        `input ${n}WhereInput { and: [${n}WhereInput!] or: [${n}WhereInput!] not: ${n}WhereInput ${relations} }`,
    )
    const [args] = argsOf(`type Query { items(where: T0WhereInput): [Item] }\n${inputs.join('\n')}`)
    assert.equal(args!.length, 1 + 24 * 27)
    assert.equal(new Set(args).size, args!.length)
    assert.ok(args!.includes('where.and') && args!.includes('where.T1.not'))
    assert.ok(!args!.some(path => path.startsWith('where.and.')))
  })

  test('every operation expands a shared input type afresh', () => {
    const sdl =
      'type Mutation { add(input: NoteInput!): Note edit(id: ID!, input: NoteInput!): Note }\n' +
      'input NoteInput { ownerId: ID }'
    assert.deepEqual(argsOf(sdl), [
      ['input', 'input.ownerId'],
      ['id', 'input', 'input.ownerId'],
    ])
  })

  test('clean twin: an output type and an undeclared type are named, never expanded', () => {
    const sdl =
      'type Query { a(user: User, filter: Elsewhere): User }\ntype User { secret(of: ID): String }'
    assert.deepEqual(argsOf(sdl), [['user', 'filter']])
  })
})

test('both nested surfaces survive the shared-plane write and read', async t => {
  const repoRoot = tmp(t)
  const plane = tmp(t)
  const Node = object({
    roleId: STRING,
    profile: object({ tier: STRING }),
    children: listOf(ref('Node')),
  })
  const files = {
    'app-a/openapi.json': JSON.stringify(specOf(json(listOf(ref('Node'))), { Node }), null, 2),
    'app-a/schema.graphql': [
      'type Mutation {',
      '  createNote(input: CreateNoteInput!, dryRun: Boolean = false): Note',
      '}',
      'input CreateNoteInput { ownerId: ID!, visibility: Visibility, parent: CreateNoteInput }',
    ].join('\n'),
  }
  for (const [rel, text] of Object.entries(files)) {
    mkdirSync(dirname(join(repoRoot, rel)), { recursive: true })
    writeFileSync(join(repoRoot, rel), text)
  }
  const surface = createSeamSurface({
    timeline: UNRECORDED_TURN0,
    runtime: liveHostRuntime,
    repoRoot,
    origins: ['http://127.0.0.1:3000'],
    externalReport: null,
    runtimeSpecRows: [],
    listTemplates: () => [],
    rolePairs: () => [],
    bump: () => undefined,
  })
  await surface.seedSharedPlane(plane, new AbortController().signal)
  await surface.drainCodeGraph()

  assert.deepEqual(
    planeOpenapiRoutesOf(plane).map(r => [r.method, r.pathTemplate, r.paramSlots]),
    [
      [
        'POST',
        '/members',
        ['roleId', 'profile', 'children', 'profile.tier'].map(name => ({ name, location: 'body' })),
      ],
    ],
  )
  assert.deepEqual(planeDeclaredGraphqlOf(plane), [
    {
      opType: 'mutation',
      field: 'createNote',
      args: ['input', 'dryRun', 'input.ownerId', 'input.visibility', 'input.parent'],
      declaringFile: 'app-a/schema.graphql',
      line: 2,
      schemaGroup: 'sdl-1',
    },
  ])
})
