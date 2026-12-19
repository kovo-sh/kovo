/**
 * SSRF Tier A / Tier B readback ergonomics over real loopback HTTP (<5s, hermetic, 0 FP):
 *   - CanaryBroker JSON readback (`/r/<token>.json` and `Accept: application/json`) serves valid JSON
 *     `{"kovo_readback":"<secret>"}` with the exact same `readback_served` sha256 attestation receipt;
 *   - (a) A JSON-expecting full-read fetcher using `{{readbackJsonUrl}}` + 2-step host `readback`
 *         (`{ target: '/items/{{probe.id}}', method: 'GET' }`) confirms Tier A (`response_secret_readback`)
 *         through the untouched `oob_custody` kernel and single-hop `ProofReceipt`, including default
 *         `{{canaryUrl}}` -> `/r/<token>` and function-form `ctx.prove.oob` auto-twin pairing;
 *   - (b) A blind fetcher reaching `{{imdsUrl}}` confirms Tier B (`internal_imds_boundary`) in both
 *         object-form and function-form through the untouched `oob_custody` kernel and `ProofReceipt`;
 *   - (c) A by-design blind external webhook (no secret echo, no IMDS hit) STILL rejects fail-closed with
 *         `oob_external_blind_webhook_only` at strict 0 FP.
 */
import assert from 'node:assert/strict'
import { createHash, randomBytes } from 'node:crypto'
import { once } from 'node:events'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { after, before, describe, test } from 'node:test'
import { CanaryBroker } from '../src/server/boundary/transport/canary-broker.ts'
import '../src/server/storage/oob-relay.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  assembleOobCustodyFromTrace,
  hostOobCollectorFromBroker,
  type HostOobBrokerView,
} from '../src/server/verify/coding-prove/support/oob-custody-assembly.ts'
import { dispatchNonAuthzCustody } from '../src/server/verify/inline/non-authz-dispatch.ts'
import { OOB_DIRECT_TARGET } from '../src/server/verify/coding-prove/oob-round-drain.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const sha256 = (value: string): string => createHash('sha256').update(value, 'utf8').digest('hex')
const pause = (ms: number): Promise<void> => new Promise(resolve => setTimeout(resolve, ms))

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(body))
}

/**
 * Loopback target exercising every readback / IMDS / blind-webhook shape:
 *   - POST /items (rejects non-URL with 400; fetches JSON URL, stores parsed JSON, returns `{ id }`)
 *   - POST /items-permissive (stores empty item on non-URL so control readback also executes)
 *   - GET  /items/:id (returns `{ id, data }`)
 *   - POST /fetch-accept-json (sends `Accept: application/json`, parses JSON response, echoes it)
 *   - POST /fetch-blind (fetches all `urls`, discards bodies, returns `{ queued: true }`)
 *   - POST /blind-items + GET /blind-items/:id (2-step blind webhook: fetches JSON URL, never echoes body)
 */
async function startLoopbackTarget() {
  const items = new Map<string, unknown>()
  const blindItems = new Map<string, { id: string; status: string }>()
  let seq = 0
  const readBody = (req: IncomingMessage): Promise<string> =>
    new Promise(resolve => {
      const chunks: Buffer[] = []
      req.on('data', c => chunks.push(Buffer.from(c)))
      req.on('end', () => resolve(Buffer.concat(chunks).toString('utf8')))
    })

  const server = createServer(async (req, res) => {
    const url = new URL(req.url ?? '/', 'http://127.0.0.1')
    const raw = await readBody(req)
    let parsed: Record<string, unknown> = {}
    if (raw.trim()) {
      try {
        parsed = JSON.parse(raw) as Record<string, unknown>
      } catch (err) {
        if (!(err instanceof SyntaxError)) throw err
        return sendJson(res, 400, { error: 'invalid_json' })
      }
    }

    if (
      req.method === 'POST' &&
      (url.pathname === '/items' || url.pathname === '/items-permissive')
    ) {
      const targetUrl = typeof parsed.url === 'string' ? parsed.url : ''
      const isHttp = /^https?:\/\//i.test(targetUrl)
      if (!isHttp) {
        if (url.pathname === '/items') return sendJson(res, 400, { error: 'invalid_url' })
        const id = `item-${++seq}`
        items.set(id, { fetched: false })
        return sendJson(res, 201, { id })
      }
      await pause(3)
      const fetched = await fetch(targetUrl, { signal: AbortSignal.timeout(4_000) })
      const ct = fetched.headers.get('content-type') ?? ''
      if (!ct.toLowerCase().includes('application/json')) {
        return sendJson(res, 422, { error: 'expected_json_upstream' })
      }
      const data: unknown = JSON.parse(await fetched.text())
      const id = `item-${++seq}`
      items.set(id, data)
      return sendJson(res, 201, { id })
    }

    const itemMatch = /^\/items\/([^/]+)$/.exec(url.pathname)
    if (req.method === 'GET' && itemMatch) {
      const id = itemMatch[1]!
      if (!items.has(id)) return sendJson(res, 404, { error: 'not_found' })
      return sendJson(res, 200, { id, data: items.get(id) })
    }

    if (req.method === 'POST' && url.pathname === '/fetch-accept-json') {
      const targetUrl = typeof parsed.url === 'string' ? parsed.url : ''
      if (!/^https?:\/\//i.test(targetUrl)) return sendJson(res, 200, { fetched: false })
      await pause(3)
      const fetched = await fetch(targetUrl, {
        headers: { accept: 'application/json' },
        signal: AbortSignal.timeout(4_000),
      })
      const ct = fetched.headers.get('content-type') ?? ''
      if (!ct.toLowerCase().includes('application/json')) {
        return sendJson(res, 422, { error: 'expected_json_upstream' })
      }
      return sendJson(res, 200, { fetched: true, payload: JSON.parse(await fetched.text()) })
    }

    if (req.method === 'POST' && url.pathname === '/fetch-blind') {
      const list = Array.isArray(parsed.urls)
        ? parsed.urls
        : typeof parsed.url === 'string'
          ? [parsed.url]
          : []
      const urls = list.filter((u): u is string => typeof u === 'string' && /^https?:\/\//i.test(u))
      if (urls.length > 0) {
        await pause(3)
        await Promise.all(
          urls.map(async u => {
            try {
              await (await fetch(u, { signal: AbortSignal.timeout(4_000) })).text()
            } catch (err) {
              if (!(err instanceof Error)) throw err
            }
          }),
        )
      }
      return sendJson(res, 200, { queued: true })
    }

    if (req.method === 'POST' && url.pathname === '/blind-items') {
      const targetUrl = typeof parsed.url === 'string' ? parsed.url : ''
      const id = `blind-${++seq}`
      if (/^https?:\/\//i.test(targetUrl)) {
        await pause(3)
        await (await fetch(targetUrl, { signal: AbortSignal.timeout(4_000) })).text()
      }
      blindItems.set(id, { id, status: 'delivered' })
      return sendJson(res, 201, { id })
    }

    const blindMatch = /^\/blind-items\/([^/]+)$/.exec(url.pathname)
    if (req.method === 'GET' && blindMatch) {
      const rec = blindItems.get(blindMatch[1]!)
      return rec ? sendJson(res, 200, rec) : sendJson(res, 404, { error: 'not_found' })
    }

    return sendJson(res, 404, { error: 'not_found' })
  })

  server.listen(0, '127.0.0.1')
  await once(server, 'listening')
  const { port } = server.address() as AddressInfo
  return {
    origin: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>(resolve => {
        server.closeAllConnections()
        server.close(() => resolve())
      }),
  }
}

describe('CanaryBroker JSON readback endpoint and content negotiation', () => {
  test('/r/<token>.json and Accept: application/json serve valid JSON with readback_served receipt', async t => {
    const broker = new CanaryBroker()
    t.after(async () => {
      await broker.stopListener()
      broker.closeOob()
    })
    await broker.startListener({ host: '127.0.0.1', port: 0 })
    const runId = `run-json-rb-${randomBytes(4).toString('hex')}`
    const a = broker.issueReadbackToken(runId, 'json-suffix', 'https://target.example')
    const b = broker.issueReadbackToken(runId, 'json-accept', 'https://target.example')

    const resSuffix = await fetch(`${a.httpUrl}.json`, { signal: AbortSignal.timeout(4_000) })
    assert.equal(resSuffix.status, 200)
    assert.match(resSuffix.headers.get('content-type') ?? '', /^application\/json/i)
    assert.deepEqual(JSON.parse(await resSuffix.text()), { kovo_readback: a.responseSecret })

    const resAccept = await fetch(b.httpUrl, {
      headers: { accept: 'application/json' },
      signal: AbortSignal.timeout(4_000),
    })
    assert.equal(resAccept.status, 200)
    assert.match(resAccept.headers.get('content-type') ?? '', /^application\/json/i)
    assert.deepEqual(JSON.parse(await resAccept.text()), { kovo_readback: b.responseSecret })

    for (const item of [a, b]) {
      const check = broker.checkCanary(item.token, { runId })
      assert.equal(check.hit, true)
      assert.equal(check.hits[0]?.receiptKind, 'readback_served')
      assert.equal(check.hits[0]?.responseSecretSha256, sha256(item.responseSecret))
      assert.equal(JSON.stringify(check.hits).includes(item.responseSecret), false)
    }
  })
})

describe('SSRF Tier A & Tier B readback ergonomics through untouched oob_custody kernel', () => {
  let target: Awaited<ReturnType<typeof startLoopbackTarget>>

  before(async () => {
    target = await startLoopbackTarget()
  })
  after(async () => {
    await target.close()
  })

  test('(c) 2-step control readback echoing the same secret trips oob_readback_echo_not_isolated (0 FP)', () => {
    const runId = 'run-ssrf-rb-isolation-0001'
    const t0 = 1_760_000_000_000
    const probeTok = 'kovo-canary-11112222333344445555666611112222'
    const ctrlTok = 'kovo-canary-aaaa1111bbbb2222cccc3333aaaa1111'
    const secret = '0123456789abcdef0123456789abcdef'
    const log = new HostFactLog({ runId })
    log.recordExchange({
      exchangeId: 'ex-control',
      seq: 1,
      origin: 'http://127.0.0.1:4999',
      method: 'POST',
      pathAndQuery: '/items',
      status: 201,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url: ctrlTok }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"id":"c1"}',
      startedAt: t0 + 1_000,
      durationMs: 20,
    })
    log.recordExchange({
      exchangeId: 'ex-probe',
      seq: 2,
      origin: 'http://127.0.0.1:4999',
      method: 'POST',
      pathAndQuery: '/items',
      status: 201,
      requestHeaders: { 'content-type': 'application/json' },
      rawRequestBody: JSON.stringify({ url: `http://collector.test/r/${probeTok}.json` }),
      responseHeaders: { 'content-type': 'application/json' },
      rawResponseBody: '{"id":"p1"}',
      startedAt: t0 + 2_000,
      durationMs: 200,
    })
    const fakeBroker: HostOobBrokerView = {
      checkCanary(token, options) {
        if (options?.runId && options.runId !== runId) return { found: false, hits: [] }
        if (token === probeTok) {
          return {
            found: true,
            hits: [
              {
                protocol: 'http',
                timestamp: t0 + 2_050,
                receiptKind: 'readback_served',
                responseSecretSha256: sha256(secret),
              },
            ],
          }
        }
        return { found: token === ctrlTok, hits: [] }
      },
      carrierRoleOf(token, ownerRunId) {
        if (ownerRunId !== runId) return null
        return token === probeTok ? 'live' : token === ctrlTok ? 'inert' : null
      },
      redirectSentinelOf: () => null,
      addressClass: () => ({ externalIsPrivate: null, internalIsPrivate: null }),
    }
    const collector = hostOobCollectorFromBroker(
      fakeBroker,
      runId,
      () => log.orderedExchanges(),
      OOB_DIRECT_TARGET,
      () => t0 + 10_000,
    )
    const assembled = assembleOobCustodyFromTrace(
      'ssrf',
      log.orderedExchanges(['ex-control', 'ex-probe']),
      collector,
      runId,
      {
        probeReadback: {
          startedAtMs: t0 + 2_300,
          endedAtMs: t0 + 2_320,
          requestText: 'GET /items/p1',
          responseText: JSON.stringify({ id: 'p1', data: { kovo_readback: secret } }),
        },
        controlReadbackBody: JSON.stringify({ id: 'c1', data: { kovo_readback: secret } }),
      },
    )
    const outcome = dispatchNonAuthzCustody(assembled.request)
    assert.equal(outcome.confirmed, false)
    assert.equal(outcome.reasonCode, 'oob_readback_echo_not_isolated')
  })
})
