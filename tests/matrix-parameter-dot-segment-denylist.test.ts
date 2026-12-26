/**
 * Route denylists hold for a request target whose dot segment carries a matrix parameter (`..;`, `..;v=1`), over a real
 * loopback wire: the lab server strips `;` parameters from each segment before it resolves dot segments, so
 * `/public/..;/admin/users` is served as `/admin/users`. Matrix parameters on allowed routes stay admitted.
 */
import assert from 'node:assert/strict'
import { once } from 'node:events'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { posix } from 'node:path'
import { after, before, beforeEach, describe, test } from 'node:test'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import { RequestAdmissionEngine } from '../src/server/boundary/transport/request-admission.ts'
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

async function send(
  pathAndQuery: string,
  grantExtra: Partial<Grant>,
  options: ConstructorParameters<typeof RequestBroker>[0],
) {
  using _env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  const broker = new RequestBroker({
    resolve: async () => [{ address: '127.0.0.1', family: 4 }],
    ...options,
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
        ...grantExtra,
      },
      AbortSignal.timeout(5_000),
    )
  } finally {
    await broker.closeTransport()
  }
}

/** `/admin` denied by each of the two route denylists. */
const DENYLISTS = {
  explicit_denylist: (path: string) =>
    send(
      path,
      {},
      {
        admissionEngine: new RequestAdmissionEngine({
          env: { KOVO_ALLOW_LOCAL_LAB: '1' },
          explicitDenylist: { pathPrefixes: ['/admin'] },
        }),
      },
    ),
  staging_denylist: (path: string) =>
    send(
      path,
      {
        scopePolicy: {
          mode: 'ephemeral_lab',
          targetOrigins: [origin],
          routeDenylist: ['/admin'],
        },
      },
      {},
    ),
} as const

const REFUSED = [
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
  test('a refused spelling does reach /admin on a server that strips parameters', () => {
    for (const path of REFUSED.filter(p => !p.includes('%5c') && !p.includes('%253b'))) {
      const { stripFirst, decodeFirst } = routed(path.split('?')[0]!)
      assert.ok([stripFirst, decodeFirst].includes('/admin/users'), path)
    }
  })

  for (const [reasonCode, sendUnder] of Object.entries(DENYLISTS)) {
    test(`${reasonCode}: no spelling of a denied route is sent`, async () => {
      for (const path of REFUSED) await assert.rejects(sendUnder(path), { reasonCode }, path)
      assert.deepEqual(received, [], 'nothing reached the wire')
    })

    test(`${reasonCode}: allowed routes keep their matrix parameters on the wire`, async () => {
      for (const [path, servedAs] of Object.entries(SERVED)) {
        const res = await sendUnder(path)
        assert.deepEqual([res.status, res.body], [200, servedAs], path)
      }
      assert.deepEqual(received, Object.keys(SERVED), 'each path was sent verbatim')
    })
  }
})
