/**
 * Writes below Tier 3 through the real `RequestBroker`: on a public target only a POST the project's write allowlist
 * names, and none that destroys or uploads; in a local lab a harmless POST without a list. A failing target ends them.
 */
import assert from 'node:assert/strict'
import { test } from 'node:test'
import type { ApprovedEndpointPattern } from '../src/domain.ts'
import {
  BrokerCircuitOpen,
  BrokerDenied,
  type BrokerHttpRequest,
} from '../src/server/boundary/transport/broker.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import {
  makeLabGrant,
  makePublicGrant,
  makeStore,
  makeVirtualPublicBroker,
  setupApprovedRun,
  startHttpFixture,
  withEnv,
} from './v4-tier-helpers.ts'

const ORIGIN = 'https://sandbox.example.invalid'
const EGRESS = {
  hopCustody: 'host_choreography',
  egress: { plane: 'script_http', roundId: null },
} as const satisfies Partial<BrokerHttpRequest>
const JSON_TYPE = { 'Content-Type': 'application/json' }

/** A public target under a Tier 2 grant whose allowlist holds `patterns` (`POST` unless one says otherwise). */
function publicTarget(...patterns: { method?: 'POST' | 'PUT' | 'DELETE'; pathPattern: string }[]) {
  const sent: string[] = []
  const broker = makeVirtualPublicBroker(url => {
    sent.push(url.pathname)
    return { status: 200, headers: {}, body: '{"ok":true}' }
  })
  const sandboxWriteAllowlist = patterns.map(one => ({
    origin: ORIGIN,
    method: 'POST' as const,
    ...one,
  }))
  const grant = makePublicGrant(ORIGIN, { tier: 2, sandboxWriteAllowlist })
  const write = (pathAndQuery: string, ask: Partial<BrokerHttpRequest> = {}) =>
    broker.executeHttp(
      { ...EGRESS, origin: ORIGIN, method: 'POST', pathAndQuery, ...ask },
      grant,
      AbortSignal.timeout(5000),
    )
  return { sent, write }
}

test('a listed POST is sent, one to another path is denied', async () => {
  const { sent, write } = publicTarget({ pathPattern: '/api/v1/*' })
  const ok = await write('/api/v1/search', { headers: JSON_TYPE, body: '{"q":"test"}' })
  assert.equal(ok.status, 200)
  await assert.rejects(write('/api/admin/nuke', { headers: JSON_TYPE, body: '{}' }), BrokerDenied)
  assert.deepEqual(sent, ['/api/v1/search'])
})

test('a listed POST may carry JSON, a form, GraphQL or a Next.js action', async () => {
  const { sent, write } = publicTarget({ pathPattern: '/api/*' }, { pathPattern: '/graphql' })
  const form = { 'Content-Type': 'application/x-www-form-urlencoded' }
  const action = { 'Content-Type': 'text/plain', 'Next-Action': 'abc123' }
  await write('/api/search', { headers: JSON_TYPE, body: '{"q":"a"}' })
  await write('/api/form', { headers: form, body: 'q=a' })
  await write('/graphql', { headers: JSON_TYPE, body: '{"query":"{ me { id } }"}' })
  await write('/api/actions', { headers: action, body: '["1"]' })
  assert.deepEqual(sent, ['/api/search', '/api/form', '/graphql', '/api/actions'])
})

test('the list never allows PUT, DELETE, an upload or a destructive body', async () => {
  const { sent, write } = publicTarget(
    { method: 'DELETE', pathPattern: '/api/items/*' },
    { method: 'PUT', pathPattern: '/api/items/*' },
    { pathPattern: '/api/upload' },
    { pathPattern: '/api/search' },
  )
  const file = { name: 'file', filename: 'a.txt', contentType: 'text/plain', content: 'hi' }
  const drop = JSON.stringify({ q: '1; DROP TABLE users;--' })
  await assert.rejects(write('/api/items/1', { method: 'DELETE' }), BrokerDenied)
  await assert.rejects(write('/api/items/1', { method: 'PUT' }), BrokerDenied)
  await assert.rejects(write('/api/upload', { multipartParts: [file] }), BrokerDenied)
  await assert.rejects(write('/api/search', { headers: JSON_TYPE, body: drop }), BrokerDenied)
  assert.deepEqual(sent, [])
})

test('a project keeps the list it was created with, and has none by default', async t => {
  const { storage } = makeStore(t)
  const allowlist: ApprovedEndpointPattern[] = [
    { origin: ORIGIN, method: 'POST', pathPattern: '/api/search' },
  ]
  const storedList = async (sandboxWriteAllowlist?: ApprovedEndpointPattern[]) => {
    const { projectId } = await setupApprovedRun(storage, {
      environment: 'public',
      ...(sandboxWriteAllowlist ? { sandboxWriteAllowlist } : {}),
    })
    const row = storage.client
      .prepare('SELECT sandbox_write_allowlist AS list FROM projects WHERE id = ?')
      .get(projectId)
    return JSON.parse(String(row?.['list'])) as unknown
  }
  assert.deepEqual(await storedList(), [])
  assert.deepEqual(await storedList(allowlist), allowlist)
})

test('in a local lab a harmless POST needs no list', async t => {
  const { origin } = await startHttpFixture(t, (_req, _body, res) => res.end('{"created":true}'))
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const res = await withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
    broker.executeHttp(
      {
        ...EGRESS,
        ...{ origin, method: 'POST', pathAndQuery: '/api/orders' },
        ...{ headers: JSON_TYPE, body: '{"item":1}' },
      },
      makeLabGrant(origin, { tier: 2 }),
      AbortSignal.timeout(5000),
    ),
  )
  assert.equal(res.status, 200)
})

test('repeated 503 answers open the circuit: later writes are refused before they are sent', async t => {
  const { origin, requests } = await startHttpFixture(t, (_req, _body, res) => {
    res.statusCode = 503
    res.end('unavailable')
  })
  const broker = new SealedRunBroker({ rejectUnauthorized: false, circuit5xxThreshold: 3 })
  const write = () =>
    withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, () =>
      broker.executeHttp(
        { ...EGRESS, origin, method: 'POST', pathAndQuery: '/api/search', body: '{}' },
        makeLabGrant(origin, { tier: 2 }),
        AbortSignal.timeout(5000),
      ),
    )
  assert.equal((await write()).status, 503)
  assert.equal((await write()).status, 503)
  await assert.rejects(write(), BrokerCircuitOpen)
  await assert.rejects(write(), BrokerCircuitOpen)
  assert.equal(requests.length, 3, 'the third answer opened it; the fourth write was never sent')
})
