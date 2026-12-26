/**
 * A server whose host is unknown (a variable without a default) may be any target, so its prefix is kept there, but it
 * must not hide the prefix of a declared absolute server when no server is known to attach to a target.
 */
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { describe, test } from 'node:test'
import {
  placeDeclaredRoute,
  readDeclaredSpecDocument,
} from '../src/server/discovery/graph/world-graph-openapi.ts'
import { servedSpecRoutesOf } from '../src/server/engine/coding-swarm/served-openapi-ops.ts'

const TARGET = 'http://127.0.0.1:8080'
const PROD = { url: 'https://prod.app-a.example/v1' }
const REGIONAL = { url: 'https://{region}.app-a.example/api' }
const specOf = (servers: readonly { readonly url: string }[]) => ({
  openapi: '3.0.3',
  info: { title: 'app-a', version: '1' },
  servers,
  paths: { '/users': { get: {} } },
})
const place = (servers: readonly { readonly url: string }[], target = TARGET) => {
  const [op] = readDeclaredSpecDocument(specOf(servers), { kind: 'single_document' }).operations
  assert.ok(op)
  const { routes, rebound } = placeDeclaredRoute(op, [target], o => o === target)
  return { routes: routes.map(r => r.origin + r.routePath), rebound }
}

describe('unknown-host server beside an out-of-scope absolute server', () => {
  test('both prefixes are kept, in declared order', () => {
    const [v1, api] = [`${TARGET}/v1/users`, `${TARGET}/api/users`]
    assert.deepEqual(place([PROD, REGIONAL]), { routes: [v1, api], rebound: true })
    assert.deepEqual(place([REGIONAL, PROD]), { routes: [api, v1], rebound: true })
  })

  test('a redacted host does not hide the default prefix either', () => {
    assert.deepEqual(place([PROD, { url: 'https://[redacted]/api' }]).routes, [
      `${TARGET}/v1/users`,
      `${TARGET}/api/users`,
    ])
  })

  test('a lone unknown host keeps its prefix and moves nothing', () => {
    assert.deepEqual(place([REGIONAL]), { routes: [`${TARGET}/api/users`], rebound: false })
  })

  test('clean twin: a server known to attach leaves the out-of-scope prefix out', () => {
    for (const known of [{ url: '/app' }, { url: `${TARGET}/app` }])
      assert.deepEqual(place([PROD, known, REGIONAL]), {
        routes: [`${TARGET}/app/users`, `${TARGET}/api/users`],
        rebound: false,
      })
  })

  test('a served document reports the default mount and rows for both prefixes', () => {
    const served = servedSpecRoutesOf(
      JSON.stringify(specOf([PROD, REGIONAL])),
      '/kovo-scratch/exchanges/x.body',
      { served: TARGET, target: TARGET },
      new Set([TARGET]),
    )
    assert.equal(served.mount, '/v1')
    assert.deepEqual(served.rows.map(r => r.op).sort(), ['GET /api/users', 'GET /v1/users'])
  })

  for (const [name, status] of [
    ['an open route is reachable through a derived path', 200],
    ['clean twin: a guarded route still refuses', 401],
  ] as const)
    test(`loopback: ${name}`, async t => {
      const server = createServer((req, res) => {
        res.writeHead(req.url === '/v1/users' ? status : 404).end()
      })
      await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
      t.after(() => {
        server.closeAllConnections()
        server.close()
      })
      const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
      const statuses = await Promise.all(
        place([PROD, REGIONAL], origin).routes.map(async url => {
          const res = await fetch(url)
          await res.body?.cancel()
          return res.status
        }),
      )
      assert.deepEqual(statuses, [status, 404])
    })
})
