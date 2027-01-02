/**
 * The gate reads a request target whose dot segment carries a matrix parameter (`..;`, `..;v=1`) as every route a server may
 * serve: the lab server strips `;` parameters from each segment before it resolves dot segments, so
 * `/public/..;/admin/users` is served as `/admin/users`. Over a real loopback wire, each such path is sent verbatim.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { posix } from 'node:path'
import { after, before, beforeEach, describe, test } from 'node:test'
import {
  classifyRequestTarget,
  targetReadings,
} from '../src/server/boundary/transport/admitted-request-target.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import { withEnv } from './helpers/with-env.ts'

const received: string[] = []
let origin = ''

const withoutParameters = (path: string): string => path.replace(/;[^/]*/g, '')

/** The two orders a server may use: strip parameters and then decode, or decode and then strip. */
const routed = (path: string) => ({
  stripFirst: posix.normalize(decodeURIComponent(withoutParameters(path))),
  decodeFirst: posix.normalize(withoutParameters(decodeURIComponent(path))),
})

const server = createServer((req, res) => {
  const target = req.url ?? '/'
  received.push(target)
  res.writeHead(200, { 'content-type': 'text/plain' })
  res.end(routed(target.split('?')[0]!).decodeFirst)
})

before(async () => {
  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})

after(() => {
  server.closeAllConnections()
  server.close()
})

beforeEach(() => {
  received.length = 0
})

async function send(pathAndQuery: string) {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
  })
  try {
    return await broker.executeHttp(
      {
        hopCustody: 'host_choreography',
        egress: { plane: 'script_http', roundId: null },
        followRedirects: false,
        origin,
        method: 'GET',
        pathAndQuery,
      },
      {
        origin,
        tier: 3,
        allowLocalLab: true,
        maxRpsPerOrigin: 100,
        canRead: o => o === origin,
        audit: () => {},
      },
      AbortSignal.timeout(5_000),
    )
  } finally {
    await broker.closeTransport()
  }
}

/** Whether a policy that decides on each reading of `path` sees `/admin` or a route below it. */
function readsAsAdmin(path: string): boolean {
  const target = classifyRequestTarget(path, new URL(path, origin), true)
  assert.ok(target, path)
  return targetReadings(target).some(reading => `${reading.split('?')[0]}/`.startsWith('/admin/'))
}

const ADMIN_SPELLINGS = [
  '/public/..;/admin/users',
  '/public/..;v=1/admin/users',
  '/public/..;v=1;w=2/admin/users?page=1',
  '/public/..%3b/admin/users',
  '/public/..%253b/admin/users', // decoded twice
  '/public/%2e%2e;/admin/users',
  '/public/%2e%2e;a%2fb/admin/users', // parameters stripped before decoding
  '/public/..;a%2fb/admin/users',
  '/public/..;%5cadmin/users', // backslash separator
  '/public/..;/admin;v=1/users',
  '/public/..%2fadmin/users', // control: no matrix parameter
]

const SERVED = {
  '/public/items;v=2': '/public/items',
  '/public/..;/reports/users': '/reports/users',
  '/public/..;v=1/reports/users': '/reports/users',
  '/public/..%3b/reports/users': '/reports/users',
  '/public/%2e%2e;/reports/users': '/reports/users',
}

describe('matrix parameters on dot segments', () => {
  test('such a spelling does reach /admin on a server that strips parameters', () => {
    for (const path of ADMIN_SPELLINGS.filter(p => !p.includes('%5c') && !p.includes('%253b'))) {
      const { stripFirst, decodeFirst } = routed(path.split('?')[0]!)
      assert.ok([stripFirst, decodeFirst].includes('/admin/users'), path)
    }
  })

  test('every spelling of a route is read as that route', () => {
    for (const path of ADMIN_SPELLINGS) assert.equal(readsAsAdmin(path), true, path)
  })

  test('other routes are not read as it, and keep their matrix parameters on the wire', async () => {
    for (const [path, servedAs] of Object.entries(SERVED)) {
      assert.equal(readsAsAdmin(path), false, path)
      const res = await send(path)
      assert.deepEqual([res.status, res.body], [200, servedAs], path)
    }
    assert.deepEqual(received, Object.keys(SERVED), 'each path was sent verbatim')
  })
})
