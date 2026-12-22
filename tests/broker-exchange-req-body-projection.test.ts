/**
 * `BrokerExchangeResult.reqBody`: the redacted projection of the originating request's wire body, populated by both
 * the H1 and H2 dispatch stages. Bodyless requests project `null`; a 303 rewrite keeps the originating write body; a
 * 307 re-send keeps the same body; persona/registered secrets are scrubbed before the body ceiling clips the text.
 * Real 127.0.0.1 HTTP/1.1 and h2c servers (no stubbed transport).
 */
import assert from 'node:assert/strict'
import { createServer, type IncomingMessage, type ServerResponse } from 'node:http'
import {
  createServer as createH2Server,
  type Http2Server,
  type ServerHttp2Session,
  type ServerHttp2Stream,
} from 'node:http2'
import type { AddressInfo } from 'node:net'
import test, { after, before, describe } from 'node:test'
import type { ResolvedPersona } from '../src/server/boundary/custody/vault.ts'
import { RequestBroker } from '../src/server/boundary/transport/broker.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import { projectRequestBody } from '../src/server/boundary/transport/broker-exchange-stages.ts'
import { withEnv } from './helpers/with-env.ts'

const PERSONA_TOKEN = 'persona-bearer-token-value-7f3a9c'
const CALLER_SECRET = 'caller-named-secret-value-51be02'

type Seen = { method: string; path: string; body: string }
const h1Seen: Seen[] = []
let h1Origin = ''
let h2Origin = ''

const h1Server = createServer((req: IncomingMessage, res: ServerResponse) => {
  const chunks: Buffer[] = []
  req.on('data', (c: Buffer) => chunks.push(c))
  req.on('end', () => {
    const path = req.url ?? '/'
    h1Seen.push({ method: req.method ?? '', path, body: Buffer.concat(chunks).toString('utf8') })
    if (path === '/see-other') {
      res.writeHead(303, { location: '/landing' }).end()
      return
    }
    if (path === '/temp-redirect') {
      res.writeHead(307, { location: '/moved-write' }).end()
      return
    }
    res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
  })
})
// Http2Server has no closeAllConnections(); its real teardown is destroying the tracked sessions below.
const h2Server: Http2Server & { closeAllConnections?: () => void } = createH2Server()
const h2Sessions = new Set<ServerHttp2Session>()
h2Server.on('session', s => {
  h2Sessions.add(s)
  s.once('close', () => h2Sessions.delete(s))
})
h2Server.on('stream', (stream: ServerHttp2Stream) => {
  stream.resume()
  stream.on('end', () => {
    stream.respond({ ':status': 200, 'content-type': 'application/json' })
    stream.end('{"ok":true}')
  })
})

before(async () => {
  await new Promise<void>(resolve => h1Server.listen(0, '127.0.0.1', resolve))
  await new Promise<void>(resolve => h2Server.listen(0, '127.0.0.1', resolve))
  h1Origin = `http://127.0.0.1:${(h1Server.address() as AddressInfo).port}`
  h2Origin = `http://127.0.0.1:${(h2Server.address() as AddressInfo).port}`
})
after(async () => {
  for (const s of h2Sessions) s.destroy()
  h1Server.closeAllConnections()
  h2Server.closeAllConnections?.()
  await new Promise<void>(resolve => h1Server.close(() => resolve()))
  await new Promise<void>(resolve => h2Server.close(() => resolve()))
})

function persona(origin: string): ResolvedPersona {
  return {
    id: 'persona-req-body',
    handle: 'req_body_user',
    roleLabel: 'member',
    originAllowlist: [origin],
    authKind: 'bearer',
    headerName: null,
    secret: PERSONA_TOKEN,
    canaryMarkers: [],
  }
}

function grantFor(origin: string): Grant {
  return {
    origin,
    tier: 3,
    allowLocalLab: true,
    maxRpsPerOrigin: 100,
    personas: new Map([['req_body_user', persona(origin)]]),
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    canRead: o => o === origin,
    audit: () => {},
  }
}

async function withBroker<T>(fn: (broker: RequestBroker) => Promise<T>): Promise<T> {
  return withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' }, async () => {
    const broker = new RequestBroker({
      resolve: async () => [{ address: '127.0.0.1', family: 4 }],
      transportConfig: { http2: false },
    })
    try {
      return await fn(broker)
    } finally {
      await broker.closeTransport()
    }
  })
}

const jsonHeaders = { 'Content-Type': 'application/json' }

describe('broker request-body projection', () => {
  test('H1 POST/PATCH/PUT bodies project redacted text; bodyless GET/DELETE project null', async () => {
    await withBroker(async broker => {
      const grant = grantFor(h1Origin)
      const sig = AbortSignal.timeout(5_000)
      for (const method of ['POST', 'PATCH', 'PUT'] as const) {
        const body = JSON.stringify({ title: `via-${method}`, n: 1 })
        const res = await broker.executeHttp(
          {
            hopCustody: 'host_choreography',
            origin: h1Origin,
            method,
            pathAndQuery: '/items',
            headers: jsonHeaders,
            body,
          },
          grant,
          sig,
        )
        assert.equal(res.status, 200)
        assert.deepEqual(
          res.reqBody,
          { text: body, wireBytes: Buffer.byteLength(body), truncated: false },
          method,
        )
      }
      for (const method of ['GET', 'DELETE', 'HEAD'] as const) {
        const res = await broker.executeHttp(
          { hopCustody: 'host_choreography', origin: h1Origin, method, pathAndQuery: '/items' },
          grant,
          sig,
        )
        assert.equal(res.reqBody, null, `${method} without a body projects null`)
      }
    })
  })

  test('H1 redirected writes keep the originating body (303 rewrite and 307 re-send)', async () => {
    await withBroker(async broker => {
      const grant = grantFor(h1Origin)
      const sig = AbortSignal.timeout(5_000)
      const body = '{"action":"update","value":2}'
      h1Seen.length = 0
      const seeOther = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          origin: h1Origin,
          method: 'POST',
          pathAndQuery: '/see-other',
          headers: jsonHeaders,
          body,
        },
        grant,
        sig,
      )
      assert.deepEqual(
        h1Seen.map(s => `${s.method} ${s.path}`),
        ['POST /see-other', 'GET /landing'],
      )
      assert.equal(seeOther.finalPathAndQuery, '/landing')
      assert.equal(
        seeOther.reqBody?.text,
        body,
        'a 303 rewrite still records the write body the exchange sent',
      )

      h1Seen.length = 0
      const temp = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          origin: h1Origin,
          method: 'PUT',
          pathAndQuery: '/temp-redirect',
          headers: jsonHeaders,
          body,
        },
        grant,
        sig,
      )
      assert.deepEqual(
        h1Seen.map(s => `${s.method} ${s.path} ${s.body}`),
        [`PUT /temp-redirect ${body}`, `PUT /moved-write ${body}`],
      )
      assert.equal(temp.finalPathAndQuery, '/moved-write')
      assert.equal(temp.reqBody?.text, body)
    })
  })

  test('H1 scrubs persona and caller-named secrets from the projected body (never on the wire copy)', async () => {
    await withBroker(async broker => {
      const grant = grantFor(h1Origin)
      const body = JSON.stringify({
        echo: PERSONA_TOKEN,
        other: CALLER_SECRET,
        keep: 'visible-field',
      })
      h1Seen.length = 0
      const res = await broker.executeHttp(
        {
          hopCustody: 'host_choreography',
          origin: h1Origin,
          method: 'POST',
          pathAndQuery: '/items',
          persona: 'req_body_user',
          headers: jsonHeaders,
          body,
          secrets: [{ value: CALLER_SECRET, placeholder: '[caller-secret]' }],
        },
        grant,
        AbortSignal.timeout(5_000),
      )
      assert.equal(h1Seen[0]?.body, body, 'the wire carries the caller body verbatim')
      const text = res.reqBody?.text ?? ''
      assert.ok(!text.includes(PERSONA_TOKEN), 'persona credential scrubbed')
      assert.ok(!text.includes(CALLER_SECRET), 'caller-named secret scrubbed')
      assert.ok(text.includes('visible-field'))
      assert.equal(res.reqBody?.wireBytes, Buffer.byteLength(body))
    })
  })

  test('H2 dispatch projects the same body field; bodyless GET projects null', async () => {
    await withBroker(async broker => {
      const grant = grantFor(h2Origin)
      const sig = AbortSignal.timeout(5_000)
      const body = JSON.stringify({ via: 'h2', secret: CALLER_SECRET })
      const post = await broker.executeHttp2Exchange(
        {
          hopCustody: 'host_choreography',
          origin: h2Origin,
          method: 'POST',
          pathAndQuery: '/items',
          headers: jsonHeaders,
          body,
          secrets: [{ value: CALLER_SECRET, placeholder: '[caller-secret]' }],
        },
        grant,
        sig,
      )
      assert.equal(post.status, 200)
      assert.ok(post.reqBody, 'H2 POST carries a projection')
      assert.ok(!post.reqBody.text.includes(CALLER_SECRET))
      assert.ok(post.reqBody.text.includes('"via":"h2"'))
      const get = await broker.executeHttp2Exchange(
        {
          hopCustody: 'host_choreography',
          origin: h2Origin,
          method: 'GET',
          pathAndQuery: '/items',
        },
        grant,
        sig,
      )
      assert.equal(get.reqBody, null)
    })
  })

  test('projection redacts before clipping at the exchange body ceiling and reports truncation', () => {
    const secret = { value: 'abcdefghijklmnop-secret', placeholder: '[s]' }
    const clipped = projectRequestBody(`xx${secret.value}yyyy`, [secret], 4)
    assert.deepEqual(clipped, {
      text: 'xx[s',
      wireBytes: Buffer.byteLength(`xx${secret.value}yyyy`),
      truncated: true,
    })
    assert.equal(projectRequestBody('', [], 10), null)
    assert.equal(projectRequestBody(null, [], 10), null)
    assert.deepEqual(projectRequestBody(Buffer.from('bin-part'), [], 64), {
      text: 'bin-part',
      wireBytes: 8,
      truncated: false,
    })
  })
})
