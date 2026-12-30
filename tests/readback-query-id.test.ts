/** A recorded path can be the whole request line; its query is no part of the id. Same record, with and without a query. */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import {
  actedObjectOf,
  pathIdsOf,
} from '../src/server/verify/policy-corroboration/readback-delta.ts'
import type { KisFact } from '../src/server/verify/replay/kernel-input-snapshot.ts'
import { exportSnapshotOf } from './fixtures/c111-open-by-design/timestamped-export-twin.ts'

const fact = (exchangeId: string, seq: number, over: Partial<KisFact>): KisFact => ({
  ...{ exchangeId, seq, origin: 'http://app-a.test', method: 'GET', path: '/', status: 200 },
  ...{ actorPersona: 'alice', actorTenant: 'team-a', isAnonymous: false },
  ...{
    stateUniverse: { kind: 'canonical' },
    requestHeaders: {},
    responseHeaders: { 'content-type': 'application/json' },
  },
  ...over,
})
const tie = (readPath: string, method: string, probePath: string) => {
  const read = fact('read', 1, { path: readPath, responseBody: '{"title":"Plan"}' })
  const probe = fact('probe', 2, {
    method,
    path: probePath,
    actorPersona: 'bob',
    responseBody: '{"ok":true}',
  })
  return actedObjectOf(exportSnapshotOf([read, probe], 'probe'), read, probe, 'possible')
}
describe('the object a read shows', () => {
  for (const [read, method, write] of [
    ['/orders/7', 'POST', '/orders/7/approve'],
    ['/orders/7?expand=items', 'POST', '/orders/7/approve'],
    ['/orders/7?tag=a&tag=b', 'POST', '/orders/7/approve'],
    ['/orders/7', 'DELETE', '/orders/7'],
    ['/orders/7?expand=items', 'DELETE', '/orders/7'],
    ['/orders/7', 'DELETE', '/orders/7?force=1&force=2'],
  ] as const)
    test(`${read} shows what ${method} ${write} acted on`, () =>
      assert.equal(tie(read, method, write), 'path'))
  for (const read of ['/orders/8', '/orders/8?expand=items', '/orders/8?next=/orders/7'])
    test(`CLEAN: ${read} shows another record`, () =>
      assert.equal(tie(read, 'DELETE', '/orders/7'), 'unnamed'))
  test('CLEAN: an id only the query names still tells two records apart', () =>
    assert.equal(tie('/doc?id=7', 'DELETE', '/doc?id=8'), 'unnamed'))
  test('ids of a path leave the query out', () =>
    assert.deepEqual(
      pathIdsOf(fact('a', 1, { path: '/orders/7?expand=items' })),
      pathIdsOf(fact('b', 1, { path: '/orders/7' })),
    ))
})
