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
import {
  extractStaticSdlRoutes,
  sdlRootOperations,
} from '../src/server/discovery/providers/phase0/static-routes.ts'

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
  assert.deepEqual(sdlRootOperations(EMITTED_SCHEMA), [
    { kind: 'query', field: 'workspaceNote', line: 14 },
    { kind: 'query', field: 'notes', line: 18 },
    { kind: 'mutation', field: 'updateNote', line: 22 },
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

test('repeated SDL root fields keep the first declaration only', () => {
  const sdl = 'type Query {\n  me: User\n}\nextend type Query {\n  me: User\n  other: User\n}\n'
  assert.deepEqual(sdlRootOperations(sdl), [
    { kind: 'query', field: 'me', line: 2 },
    { kind: 'query', field: 'other', line: 6 },
  ])
})

test('declared-spec provider does not re-project SDL operations (single SDL path)', t => {
  const delta = extractCodeRoutesDelta(
    { root: writeRepo(t) },
    ['http://127.0.0.1:3000'],
    new AbortController().signal,
  )
  assert.ok(delta)
  assert.deepEqual(delta.endpoints, [])
  assert.deepEqual(delta.params, [])
})
