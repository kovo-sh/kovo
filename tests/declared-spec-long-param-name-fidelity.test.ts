/**
 * Proof (P1 candidate 6): declared OpenAPI parameter names and request-body property keys longer than 40 chars must
 * round-trip verbatim from the spec, because every probe binds the declared name on the wire. A display-truncated name
 * (`…` suffix) never exists on the target, and a path-param name no longer matches its `{slot}` in the template.
 * Clean twin: names <= 40 chars keep passing.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { readDeclaredSpecDocument } from '../src/server/discovery/graph/world-graph-openapi.ts'
import { declaredBodyFieldPaths } from '../src/server/discovery/graph/world-graph-openapi-body.ts'

const LONG_HEADER = 'X-Tenant-Correlation-Request-Identifier-V2'
const LONG_QUERY = 'filter[relationships.organization.attributes.name]'
const LONG_PATH = 'organizationMembershipInvitationIdentifier'
const LONG_BODY_KEY = 'organization_membership_invitation_expires_at'

function doc(names: { header: string; query: string; path: string; body: string }) {
  return {
    openapi: '3.0.3',
    paths: {
      [`/invites/{${names.path}}`]: {
        post: {
          parameters: [
            { name: names.path, in: 'path', required: true },
            { name: names.header, in: 'header' },
            { name: names.query, in: 'query' },
          ],
          requestBody: {
            content: {
              'application/json': {
                schema: { type: 'object', properties: { [names.body]: { type: 'string' } } },
              },
            },
          },
        },
      },
    },
  }
}

describe('declared spec long parameter-name fidelity', () => {
  test('names > 40 chars bind verbatim (header, query, path slot, body key)', () => {
    for (const n of [LONG_HEADER, LONG_QUERY, LONG_PATH, LONG_BODY_KEY]) assert.ok(n.length > 40, n)
    const [op] = readDeclaredSpecDocument(
      doc({ header: LONG_HEADER, query: LONG_QUERY, path: LONG_PATH, body: LONG_BODY_KEY }),
      { kind: 'single_document' },
    ).operations
    assert.ok(op)
    const names = op.params.map(p => p.name)
    assert.ok(names.includes(LONG_HEADER), `header truncated: ${JSON.stringify(names)}`)
    assert.ok(names.includes(LONG_QUERY), `query truncated: ${JSON.stringify(names)}`)
    const pathParam = op.params.find(p => p.location === 'path')
    assert.equal(pathParam?.name, LONG_PATH)
    assert.ok(
      op.rawPath.includes(`{${pathParam?.name}}`),
      'path param no longer matches its template slot',
    )
    assert.deepEqual(
      declaredBodyFieldPaths(op.bodies).map(b => b.name),
      [LONG_BODY_KEY],
    )
    for (const name of [...names, ...declaredBodyFieldPaths(op.bodies).map(b => b.name)])
      assert.ok(!name.includes('…'), `non-wire ellipsis in ${name}`)
  })

  test('clean twin: short names are preserved unchanged', () => {
    const [op] = readDeclaredSpecDocument(
      doc({ header: 'X-Tenant-Id', query: 'filter[name]', path: 'inviteId', body: 'expires_at' }),
      { kind: 'single_document' },
    ).operations
    assert.ok(op)
    assert.deepEqual(
      op.params.map(p => p.name).sort(),
      ['X-Tenant-Id', 'filter[name]', 'inviteId'].sort(),
    )
    assert.deepEqual(
      declaredBodyFieldPaths(op.bodies).map(b => b.name),
      ['expires_at'],
    )
  })
})
