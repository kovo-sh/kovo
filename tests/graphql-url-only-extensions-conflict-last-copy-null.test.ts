/**
 * @kernel
 * systemic-33468ae29f: a URL-only request may repeat `?extensions=` with a persisted query first and a last copy that is
 * no envelope (empty, `{}`, not JSON). The request alone does not show that a GraphQL server answers it, and a REST route
 * ignores the key, so it stays a REST read: as an opaque non-read, a plain GET counted as a create or a committed write
 * (R3-05 findings 3 and 4). The public-route veto needs no relabel: two transports on one path already overlap.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import {
  decodeProtocolRequest,
  protocolOperationsOverlapForPublicVeto,
  type ProtocolRequestInput,
} from '../src/server/protocol/operation-ir.ts'

const extensions = { persistedQuery: { version: 1, sha256Hash: 'a'.repeat(64) } }
const PERSISTED = JSON.stringify(extensions)

const get = (route: string, copies: readonly string[]): ProtocolRequestInput => ({
  origin: 'http://app.test',
  method: 'GET',
  path: `${route}?${copies.map(c => `extensions=${encodeURIComponent(c)}`).join('&')}`,
})
const served = (id: string) => ({
  status: 200,
  headers: { 'content-type': 'application/json' },
  json: { data: { item: { id, body: 'text' } } },
})

describe('systemic-33468ae29f: a repeated URL `extensions` whose last copy is no envelope', () => {
  for (const last of ['', '{}', 'not-json']) {
    const copies = [PERSISTED, last]
    const name = JSON.stringify(last)

    it(`stays a REST read on any route (last copy ${name})`, () => {
      for (const route of ['/api/projects', '/api/cards/inv_q7Kd2LmZ9pXw', '/graphql']) {
        const d = decodeProtocolRequest(get(route, copies))
        assert.equal(d.transport, 'rest', route)
        assert.equal(d.isReadOperation, true, route)
      }
    })

    it(`still joins the public-route veto when served to an anonymous caller (last copy ${name})`, () => {
      const probes: ProtocolRequestInput[] = [
        get('/graphql', [PERSISTED]),
        get('/graphql', copies),
        {
          origin: 'http://app.test',
          method: 'POST',
          path: '/graphql',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify({ extensions }),
        },
      ]
      for (const probe of probes)
        assert.equal(
          protocolOperationsOverlapForPublicVeto(
            get('/graphql', copies),
            served('r2'),
            probe,
            served('r1'),
          ),
          true,
        )
    })
  }

  it('twin: one persisted query, or byte-identical copies of it, stays an exact GraphQL read', () => {
    for (const copies of [[PERSISTED], [PERSISTED, PERSISTED]]) {
      const d = decodeProtocolRequest(get('/graphql', copies))
      assert.equal(d.transport, 'graphql')
      assert.equal(d.isReadOperation, true)
      assert.equal(d.fidelity.kind, 'exact')
    }
  })
})
