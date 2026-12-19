/**
 * Loopback network-fixture transport (`KOVO_NETWORK_FIXTURE`, built by the production `createBroker` factory) reads
 * the fixture response body bounded in BYTES: it keeps at most the request's `maxBodyBytes`, stops reading past the
 * cap, and reports `bodyTruncated` honestly (UTF-8 multibyte bodies are capped by bytes, not UTF-16 code units).
 */
import assert from 'node:assert/strict'
import { createServer, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { test, type TestContext } from 'node:test'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import { createBroker } from '../src/server/execution.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import { withEnv } from './helpers/with-env.ts'
import { makeStore } from './v4-tier-helpers.ts'

const ORIGIN = 'https://app.example.com'
const CAP = 1024

const BODIES: Record<string, string> = {
  '/ascii': 'a'.repeat(CAP * 64),
  '/multibyte': 'é中\u{1f600}'.repeat(CAP * 8),
  '/small': 'ok-é',
}

function grantFor(origin: string): Grant {
  return {
    runId: 'fixture-byte-limit',
    scopeRevision: 1,
    tier: 1,
    allowLocalLab: true,
    origin,
    maxRpsPerOrigin: 1000,
    canRead: (o: string) => o === origin,
    canWrite: () => false,
    canUseAuth: () => false,
    audit: () => undefined,
  } as unknown as Grant
}

async function fixtureBroker(t: TestContext, runId: string) {
  const server = createServer((req, res: ServerResponse) => {
    const target = new URL(String(req.headers['x-kovo-fixture-target'] ?? 'http://x/'))
    res.writeHead(200, { 'content-type': 'text/plain; charset=utf-8' })
    res.end(BODIES[target.pathname] ?? '')
  })
  await new Promise<void>(resolve => server.listen(0, '127.0.0.1', resolve))
  t.after(() => server.close())
  const env = withEnv({
    KOVO_NETWORK_FIXTURE: `http://127.0.0.1:${(server.address() as AddressInfo).port}`,
  })
  t.after(() => env[Symbol.dispose]())
  const { storage } = makeStore(t, 'fixture-byte-limit-db-')
  t.after(() => runAllRunDisposers(runId))
  return createBroker({ storage, canaryBroker: new CanaryBroker({ storage }) })
}

async function fetchPath(t: TestContext, pathAndQuery: string) {
  const runId = `fixture-byte-limit-${pathAndQuery.slice(1)}`
  const broker = await fixtureBroker(t, runId)
  return broker.executeHttp(
    { origin: ORIGIN, method: 'GET', pathAndQuery, runId, maxBodyBytes: CAP },
    grantFor(ORIGIN),
    AbortSignal.timeout(5_000),
  )
}

test('fixture transport truncates an oversized ASCII body at the byte cap', async t => {
  const out = await fetchPath(t, '/ascii')
  assert.equal(out.status, 200)
  assert.equal(out.bodyTruncated, true)
  assert.ok(out.bodyBytes <= CAP, `bodyBytes ${out.bodyBytes} must not exceed ${CAP}`)
  assert.ok(Buffer.byteLength(out.body, 'utf8') <= CAP)
})

test('fixture transport caps a multibyte UTF-8 body by bytes, not UTF-16 code units', async t => {
  const out = await fetchPath(t, '/multibyte')
  assert.equal(out.bodyTruncated, true)
  assert.ok(out.bodyBytes <= CAP, `bodyBytes ${out.bodyBytes} must not exceed ${CAP}`)
  // A UTF-16 slice to CAP code units would keep ~2.5x CAP bytes of this body.
  assert.ok(out.body.length < CAP, `decoded body length ${out.body.length} reflects a byte cap`)
})

test('fixture transport reports an in-cap body untruncated with its exact byte count', async t => {
  const out = await fetchPath(t, '/small')
  assert.equal(out.bodyTruncated, false)
  assert.equal(out.body, BODIES['/small'])
  assert.equal(out.bodyBytes, Buffer.byteLength(BODIES['/small']!, 'utf8'))
})
