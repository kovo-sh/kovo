import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { parseGraphqlSdlOperations } from '../src/server/discovery/audit/data-access-obligations.ts'

const fields = (sdl: string, root: 'Query' | 'Mutation'): string[] =>
  parseGraphqlSdlOperations(sdl, 'schema.graphql')
    .filter(o => o.type === root)
    .map(o => o.field)

describe('GraphQL SDL operation extraction', () => {
  test('parseGraphqlSdlOperations merges extend type Query/Mutation blocks in declaration order', () => {
    const sdl = [
      'type Query {\n  me: User\n}',
      'type Mutation {\n  login(email: String!): Session\n}',
      'extend type Query {\n  projects(first: Int): [Project!]!\n  project(id: ID!): Project\n}',
      'extend type Mutation {\n  archiveProject(id: ID!): Project\n}',
      'extend type Query {\n  invoices: [Invoice]\n}',
    ].join('\n\n')
    assert.deepEqual(fields(sdl, 'Query'), ['me', 'projects', 'project', 'invoices'])
    assert.deepEqual(fields(sdl, 'Mutation'), ['login', 'archiveProject'])
  })

  test('parseGraphqlSdlOperations keeps fields after a """block""" description containing # and quotes', () => {
    const sdl = [
      '"""',
      'Block # note with "quotes", a { brace } and an escaped \\""" triple',
      '"""',
      'type Mutation {',
      '  """Block # note"""',
      '  createIssue(title: String!): Issue',
      '  closeIssue(id: ID!): Issue',
      '}',
      'type Issue { id: ID! }',
    ].join('\n')
    assert.deepEqual(fields(sdl, 'Mutation'), ['createIssue', 'closeIssue'])
  })
})
