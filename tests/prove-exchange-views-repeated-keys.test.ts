/**
 * C60 H0b: the tenancy / RBAC kernel views never erase a repeated request key last-wins. A repeated query key reaches
 * the kernel through the ordered raw query on `path` (so its duplicate-key veto fires), and repeated form / JSON body
 * keys reach it through the verbatim wire body.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import { hasQueryConflict } from '../src/server/kernel/support/canary-object-custody.ts'
import {
  queryPairsOfPathAndQuery,
  queryRecordOf,
  toRbacExchange,
  toTenancyExchange,
} from '../src/server/verify/coding-prove/prove-exchange-views.ts'
import type { RecordedProveExchange } from '../src/server/verify/coding-prove/prove-rejection-diagnostics.ts'
import { hopCustody } from './helpers/prior-grant-custody.ts'

function recorded(href: string, over: Partial<RecordedProveExchange> = {}): RecordedProveExchange {
  const url = new URL(href)
  return {
    exchangeId: 'x1',
    seq: 1,
    origin: url.origin,
    method: 'GET',
    path: url.pathname,
    pathAndQuery: `${url.pathname}${url.search}`,
    query: queryRecordOf(url),
    rawRequestUrl: url.href,
    rawRequestHeaders: {},
    rawRequestBody: undefined,
    requestHeaders: {},
    requestBody: undefined,
    requestJson: undefined,
    status: 200,
    responseHeaders: {},
    responseBody: '{}',
    responseJson: {},
    actorPersona: 'alice',
    actorTenant: 't1',
    actorRole: 'member',
    credentialFingerprint: 'fp-a',
    usedHandles: [],
    ...over,
  }
}

const views = [
  ['tenancy', (ex: RecordedProveExchange) => toTenancyExchange(ex, hopCustody(ex))],
  ['rbac', (ex: RecordedProveExchange) => toRbacExchange(ex)],
] as const

describe('prove exchange views keep every repeated key', () => {
  for (const [name, view] of views) {
    test(`${name}: repeated query keys reach the kernel in wire order, both orders`, () => {
      for (const order of [
        ['target', 'benign'],
        ['benign', 'target'],
      ]) {
        const ex = recorded(`http://app.test/items?id=${order[0]}&x=y&id=${order[1]}`)
        const v = view(ex)
        assert.deepEqual(queryPairsOfPathAndQuery(v.path), [
          ['id', order[0]],
          ['x', 'y'],
          ['id', order[1]],
        ])
        assert.equal(v.path.split('?', 1)[0], '/items')
        // Backward-compatible single-value record beside the lossless path.
        assert.deepEqual(v.query, { id: order[1], x: 'y' })
        assert.equal(hasQueryConflict(v), true, 'the kernel duplicate-key veto sees the repeat')
      }
    })

    test(`${name}: a query without repeated keys keeps the bare pathname`, () => {
      const v = view(recorded('http://app.test/items?id=target&x=y'))
      assert.equal(v.path, '/items')
      assert.deepEqual(v.query, { id: 'target', x: 'y' })
      assert.equal(hasQueryConflict(v), false)
      assert.equal(view(recorded('http://app.test/items')).path, '/items')
    })

    test(`${name}: repeated form and JSON body keys reach the kernel verbatim`, () => {
      for (const [type, body] of [
        ['application/x-www-form-urlencoded', 'id=target&id=benign&id=target2'],
        ['application/json', '{"id":"benign","id":"target"}'],
      ] as const) {
        const ex = recorded('http://app.test/items', {
          method: 'POST',
          requestHeaders: { 'content-type': type },
          rawRequestBody: body,
          requestBody: body,
          requestJson: type === 'application/json' ? JSON.parse(body) : undefined,
        })
        assert.equal(view(ex).requestBody, body)
      }
    })
  }
})
