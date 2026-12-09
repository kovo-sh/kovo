import assert from 'node:assert/strict'
import { describe, test } from 'node:test'

import { parseGraphqlSdlOperations } from '../src/server/discovery/audit/data-access-obligations.ts'
import {
  parseGraphqlIntrospection,
  parseGraphqlSdl,
} from '../src/server/discovery/surface/graphql-schema-parser.ts'

describe('probe helper extraction', () => {
  test('parseGraphqlIntrospection unwraps NON_NULL/LIST wrappers and skips meta and non-object types', () => {
    const named = (name: string) => ({ kind: 'SCALAR', name })
    const schema = parseGraphqlIntrospection({
      queryType: { name: 'Root' },
      mutationType: null,
      types: [
        {
          kind: 'OBJECT',
          name: '__Schema',
          fields: [{ name: 'types', args: [], type: named('String') }],
        },
        { kind: 'ENUM', name: 'Color', fields: [{ name: 'red', args: [], type: named('String') }] },
        {
          kind: 'OBJECT',
          name: 'Root',
          fields: [
            {
              name: 'item',
              args: [
                { name: 'id', type: { kind: 'NON_NULL', ofType: named('ID') } },
                { name: 'tags', type: { kind: 'LIST', ofType: named('String') } },
              ],
              type: {
                kind: 'LIST',
                ofType: { kind: 'NON_NULL', ofType: { kind: 'OBJECT', name: 'Item' } },
              },
            },
            { args: [], type: named('String') },
          ],
        },
        'garbage',
      ],
    })
    assert.deepEqual(schema, {
      queryType: 'Root',
      mutationType: null,
      types: {
        Root: [
          {
            name: 'item',
            args: [
              { name: 'id', typeName: 'ID', isNonNull: true, isList: false, rawType: 'ID!' },
              {
                name: 'tags',
                typeName: 'String',
                isNonNull: false,
                isList: true,
                rawType: '[String]',
              },
            ],
            returnTypeName: 'Item',
            isList: true,
          },
        ],
      },
    })
    assert.deepEqual(parseGraphqlIntrospection({}), {
      queryType: 'Query',
      mutationType: null,
      types: {},
    })
  })

  test('parseGraphqlSdl yields the same field shape as introspection', () => {
    const schema = parseGraphqlSdl(
      '# c\ntype Query { item(id: ID!, tags: [String]): [Item!] }\ntype Mutation { save(note: String): Item }',
    )
    assert.equal(schema.queryType, 'Query')
    assert.equal(schema.mutationType, 'Mutation')
    assert.deepEqual(
      schema.types.Query![0]!.args.map(a => a.rawType),
      ['ID!', '[String]'],
    )
    assert.equal(schema.types.Query![0]!.returnTypeName, 'Item')
    assert.equal(schema.types.Query![0]!.isList, true)
  })

  test('parseGraphqlSdl merges extend type Query/Mutation blocks in parity with parseGraphqlSdlOperations', () => {
    const sdl = [
      'type Query {\n  me: User\n}',
      'type Mutation {\n  login(email: String!): Session\n}',
      'extend type Query {\n  projects(first: Int): [Project!]!\n  project(id: ID!): Project\n}',
      'extend type Mutation {\n  archiveProject(id: ID!): Project\n}',
      'extend type Query {\n  invoices: [Invoice]\n}',
    ].join('\n\n')
    const schema = parseGraphqlSdl(sdl)
    const ops = parseGraphqlSdlOperations(sdl, 'schema.graphql')
    for (const root of ['Query', 'Mutation'] as const) {
      const fromOps = ops.filter(o => o.type === root).map(o => o.field)
      assert.deepEqual(
        (schema.types[root] ?? []).map(f => f.name),
        fromOps,
        root,
      )
    }
    assert.deepEqual(
      schema.types.Query!.map(f => f.name),
      ['me', 'projects', 'project', 'invoices'],
    )
    assert.equal(schema.types.Query![1]!.args[0]!.rawType, 'Int')
  })
})
