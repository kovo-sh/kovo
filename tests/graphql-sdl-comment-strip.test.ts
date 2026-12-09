/** GraphQL SDL parsing must strip `#` comments without erasing `#` inside strings/descriptions. */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { parseGraphqlSdl } from '../src/server/discovery/surface/graphql-schema-parser.ts'

const fieldNames = (sdl: string, type: string) =>
  (parseGraphqlSdl(sdl).types[type] ?? []).map(f => f.name)

describe('parseGraphqlSdl quote-aware comment stripping', () => {
  it('keeps fields after a "..." description or default value containing #', () => {
    const sdl = [
      'type Query {',
      '  "Issue #12 tracker" issues(label: String = "bug#1", first: Int): [Issue!]!',
      '  viewer: User # trailing comment',
      '  # full-line comment with "quote',
      '  node(id: ID!): Issue',
      '}',
      'type Issue { id: ID! "Escaped \\"#\\" quote" title: String }',
    ].join('\n')
    assert.deepEqual(fieldNames(sdl, 'Query'), ['issues', 'viewer', 'node'])
    assert.deepEqual(
      parseGraphqlSdl(sdl).types.Query?.[0]?.args.map(a => a.name),
      ['label', 'first'],
    )
    assert.deepEqual(fieldNames(sdl, 'Issue'), ['id', 'title'])
  })

  it('keeps fields and types after a """block""" description containing # and quotes', () => {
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
    const parsed = parseGraphqlSdl(sdl)
    assert.deepEqual(fieldNames(sdl, 'Mutation'), ['createIssue', 'closeIssue'])
    assert.deepEqual(fieldNames(sdl, 'Issue'), ['id'])
    assert.equal(parsed.mutationType, 'Mutation')
  })
})
