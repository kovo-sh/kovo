/**
 * Lossless CSRF body binding, end to end: a real `RequestBroker` reads a token from a real 127.0.0.1 page, binds it onto
 * the script's write, and the origin records the exact bytes it received (<3s, $0).
 *
 * Every write must arrive as the script staged it plus the one carrier; bodies the binder cannot read (non-UTF-8 JSON,
 * a non-object document, a caller-supplied field) must arrive untouched. The names-only wire stamp must agree.
 */
import assert from 'node:assert/strict'
import { describe, test, type TestContext } from 'node:test'
import type { CsrfBind } from '../src/replay-spec.ts'
import type { SessionJar } from '../src/server/boundary/transport/broker-jar.ts'
import { stampWireCsrfBinding } from '../src/server/boundary/transport/broker-csrf-wire-stamp.ts'
import { RequestBroker, type Grant } from '../src/server/boundary/transport/broker.ts'
import {
  BrokerDenied,
  type BrokerHttpRequest,
  type BrokerMultipartPart,
} from '../src/server/boundary/transport/broker-types.ts'
import {
  encodeWireMultipart,
  type WireMultipartPart,
} from '../src/server/core/http/multipart-rfc2046.ts'
import { recordedRequestBody } from '../src/server/boundary/transport/broker-wire-body.ts'
import { decodeMultipartEnvelope } from '../src/server/protocol/multipart-envelope.ts'
import { REQUEST_BODY_MAX_BYTES } from '../src/server/run-safety-budgets.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { withEnv } from './helpers/with-env.ts'

const TOKEN = 'tok-5b1e9c7d3f20a846'
const FIELD = 'csrf'
const FORM = 'application/x-www-form-urlencoded'
const JSON_TYPE = 'application/json'

interface Received {
  readonly contentType: string
  readonly body: Buffer
}

/** A broker whose session jar already holds the page's token, and the bytes the origin receives from it. */
async function loopback(t: TestContext, onEvent: (kind: string) => void = () => undefined) {
  const env = withEnv({ KOVO_ALLOW_LOCAL_LAB: '1' })
  t.after(() => env[Symbol.dispose]())
  const received: Received[] = []
  const { origin } = await listenDisposable(t, (req, res) => {
    const chunks: Buffer[] = []
    req.on('data', (c: Buffer) => chunks.push(c))
    req.on('end', () => {
      if (req.method === 'GET') {
        res.writeHead(200, { 'content-type': 'text/html', 'set-cookie': 'sid=s1; Path=/' })
        res.end(`<form method="post"><input type="hidden" name="${FIELD}" value="${TOKEN}"></form>`)
        return
      }
      received.push({
        contentType: req.headers['content-type'] ?? '',
        body: Buffer.concat(chunks),
      })
      res.writeHead(200, { 'content-type': JSON_TYPE }).end('{"ok":true}')
    })
  })
  const events: string[] = []
  const grant: Grant = {
    ...{ origin, tier: 3, allowLocalLab: true, maxRpsPerOrigin: 1_000 },
    ...{ canRead: (o: string) => o === origin, audit: () => undefined, personas: new Map() },
    isStateChangeApproved: () => ({ kind: 'approved' as const }),
    storage: {
      event: (_run: string | null, kind: string) => {
        events.push(kind)
        onEvent(kind)
      },
    } as unknown as NonNullable<Grant['storage']>,
  }
  const broker = new RequestBroker({ rejectUnauthorized: false, transportConfig: { http2: false } })
  t.after(() => broker.closeTransport())
  const base = {
    ...{ hopCustody: 'host_choreography' as const, origin, pathAndQuery: '/items', session: 's' },
    egress: { plane: 'script_http' as const, roundId: null },
  }
  const execute = (req: Partial<BrokerHttpRequest> & Pick<BrokerHttpRequest, 'method'>) =>
    broker.executeHttp({ ...base, ...req }, grant, AbortSignal.timeout(5_000))
  const page = await execute({ method: 'GET', csrfBind: true })
  const send = async (
    req: Partial<BrokerHttpRequest>,
    contentType: string | null,
    csrfBind: CsrfBind = { fieldName: FIELD },
  ) => {
    const headers: Record<string, string> =
      contentType === null ? {} : { 'content-type': contentType }
    const res = await execute({ method: 'POST', csrfBind, headers, ...req })
    return { ...received.at(-1)!, res }
  }
  return { page, send, events, received }
}

const b64 = (body: string | Buffer): string => Buffer.from(body).toString('base64')
const bodyFields = (r: { res: { csrfWireBinding?: unknown } }): unknown =>
  (r.res.csrfWireBinding as { bodyFields: unknown } | null | undefined)?.bodyFields

describe('byte-splice CSRF binding over a real loopback', () => {
  test('urlencoded text and bytes keep every byte the script wrote', async t => {
    const { page, send, events } = await loopback(t)
    const echoed = /value="(\[redacted:csrf:[^"]+\])"/.exec(page.body)?.[1]
    for (const [sent, wire] of [
      ['title=a%20b', `title=a%20b&${FIELD}=${TOKEN}`],
      ['title=a%20b&', `title=a%20b&${FIELD}=${TOKEN}`],
      ['a=%FF&bare&a=~*&q=1+2', `a=%FF&bare&a=~*&q=1+2&${FIELD}=${TOKEN}`],
      [`${FIELD}=&x=%7e`, `${FIELD}=&x=%7e`],
    ] as const) {
      const asText = await send({ body: sent }, FORM)
      assert.equal(asText.body.toString('latin1'), wire)
      const asBytes = await send({ bodyBase64: b64(sent) }, FORM)
      assert.equal(asBytes.body.toString('latin1'), wire, 'bytes bind exactly like text')
      assert.deepEqual(bodyFields(asBytes), bodyFields(asText))
    }
    assert.equal((await send({}, FORM)).body.toString(), `${FIELD}=${TOKEN}`, 'an empty form')
    assert.ok(events.includes('broker.csrf.body_spliced'))

    assert.ok(echoed, 'the page shows the script a custody placeholder, not the token')
    const own = `t=a%20b&${FIELD}=${encodeURIComponent(echoed)}&z=%7e`
    for (const req of [{ body: own }, { bodyBase64: b64(own) }])
      assert.equal((await send(req, FORM)).body.toString(), `t=a%20b&${FIELD}=${TOKEN}&z=%7e`)
  })

  test('a run log that refuses the splice event never fails the write', async t => {
    const { send, events } = await loopback(t, kind => {
      if (kind === 'broker.csrf.body_spliced') throw new Error('FOREIGN KEY constraint failed')
    })
    const got = await send({ body: 'title=a%20b' }, FORM)
    assert.equal(got.body.toString(), `title=a%20b&${FIELD}=${TOKEN}`)
    assert.ok(events.includes('broker.csrf.body_spliced'))
  })

  test('JSON keeps 64-bit integers, whitespace, repeated and non-ASCII keys', async t => {
    const { send } = await loopback(t)
    const member = `"${FIELD}":"${TOKEN}"`
    for (const [sent, wire] of [
      ['{"id":9007199254740993}', `{"id":9007199254740993,${member}}`],
      ['{}', `{${member}}`],
      ['{ }', `{ ${member}}`],
      ['{"a":1.0}\r\n ', `{"a":1.0,${member}}\r\n `],
      ['{"a":1,"a":2,"s":"\\u00e9}"}', `{"a":1,"a":2,"s":"\\u00e9}",${member}}`],
      ['{"größe":"é"}', `{"größe":"é",${member}}`],
    ] as const)
      for (const req of [{ body: sent }, { bodyBase64: b64(sent) }]) {
        const got = await send(req, JSON_TYPE)
        assert.equal(got.body.toString('utf8'), wire)
        assert.deepEqual(bodyFields(got), [{ name: FIELD, kind: 'carrier' }], 'only the carrier')
      }
    const proto = await send({ body: '{"a":1}' }, JSON_TYPE, { fieldName: 'constructor' })
    assert.equal(proto.body.toString(), `{"a":1,"constructor":"${TOKEN}"}`)
  })

  test('a JSON body the binder cannot read, or that already has the key, arrives untouched', async t => {
    const { send, events } = await loopback(t)
    const latin1 = Buffer.from('{"name":"caf\xe9"}', 'latin1')
    const bom = Buffer.from('\uFEFF{"a":1}', 'utf8')
    for (const sent of [latin1, bom, '[1]', '7', '{"a":', `{"${FIELD}":"tampered"}`]) {
      const got = await send({ bodyBase64: b64(sent) }, JSON_TYPE)
      assert.deepEqual(got.body, Buffer.from(sent))
      assert.deepEqual(bodyFields(got) ?? [], [])
    }
    assert.ok(!events.includes('broker.csrf.body_spliced'))
  })
})

describe('lossless multipart over a real loopback', () => {
  const png = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0xff, 0x00])
  const parts: BrokerMultipartPart[] = [
    ...Array.from({ length: 16 }, (_, i) => ({
      ...{ name: i % 2 ? 'tag' : `größe${i}`, contentType: 'text/plain', content: `v ${i}\r\n` },
    })),
    { name: 'empty', filename: '', contentType: 'application/octet-stream', content: '' },
    { name: 'file', filename: 'a.png', contentType: 'image/png', contentBase64: b64(png) },
  ]

  test('18 parts arrive byte-identical, plus one appended carrier', async t => {
    const { send } = await loopback(t)
    const got = await send({ multipartParts: parts }, null)
    const env = decodeMultipartEnvelope(got.contentType, got.body.toString('latin1'))
    assert.ok(env)
    assert.equal(env.preamble, '')
    assert.equal(env.epilogue, '\r\n')
    const utf8 = (s: string): string => Buffer.from(s, 'latin1').toString('utf8')
    assert.deepEqual(
      env.parts.map(p => [utf8(p.name ?? ''), p.filename, p.rawBody]),
      [
        ...parts.map(p => [
          ...[p.name, p.filename],
          p.contentBase64 ? png.toString('latin1') : p.content,
        ]),
        [FIELD, undefined, TOKEN],
      ],
    )
    assert.deepEqual(bodyFields(got), [{ name: FIELD, kind: 'carrier' }])

    // The recorded envelope of a text upload is the unbound wire body, byte for byte (`filename=""` included).
    const text = parts.slice(0, 17)
    const unbound = await send({ multipartParts: text }, null, false)
    const recorded = recordedRequestBody(
      { multipartParts: text.map(({ content, ...p }) => ({ ...p, value: content! })) },
      { 'content-type': unbound.contentType },
    )
    assert.equal(recorded, unbound.body.toString('utf8'))
  })

  test('a filename holding a double quote reaches the origin as %22 and is recorded as sent', async t => {
    const { send } = await loopback(t)
    const part = { name: 'f', filename: 'canary"quote.txt', contentType: 'text/plain' }
    const got = await send({ multipartParts: [{ ...part, content: 'hello' }] }, null, false)
    const env = decodeMultipartEnvelope(got.contentType, got.body.toString('utf8'))
    assert.deepEqual(
      env?.parts.map(p => [p.name, p.filename, p.rawBody]),
      [['f', 'canary%22quote.txt', 'hello']],
    )
    const recorded = recordedRequestBody(
      { multipartParts: [{ ...part, value: 'hello' }] },
      { 'content-type': got.contentType },
    )
    assert.equal(recorded, got.body.toString('utf8'))
  })

  test('an upload past the registered budget is refused before the wire', async t => {
    const { send, received } = await loopback(t)
    const big = {
      name: 'f',
      contentType: 'text/plain',
      content: 'A'.repeat(REQUEST_BODY_MAX_BYTES),
    }
    await assert.rejects(send({ multipartParts: [big] }, null), (err: unknown) => {
      assert.ok(err instanceof BrokerDenied)
      assert.match(err.message, /request_body_too_large/)
      return true
    })
    assert.equal(received.length, 0)
    const large = { ...big, content: 'A'.repeat(REQUEST_BODY_MAX_BYTES / 2) }
    const got = await send({ multipartParts: [large] }, null)
    assert.ok(got.body.includes(large.content), 'a large upload within the budget is whole')
  })
})

describe('serializer and stamp edges', () => {
  test('the serializer escapes disposition values and refuses ambiguous framing', () => {
    const part: WireMultipartPart = { name: 'a"\r\nb', contentType: 'text/plain', content: 'x' }
    const framed = encodeWireMultipart([part], 'B')
    assert.equal(
      framed.kind === 'encoded' && framed.body,
      '--B\r\nContent-Disposition: form-data; name="a%22%0D%0Ab"\r\nContent-Type: text/plain\r\n\r\nx\r\n--B--\r\n',
    )
    const reasonOf = (over: Partial<WireMultipartPart>): string => {
      const out = encodeWireMultipart([{ ...part, ...over }], 'B')
      return out.kind === 'refused' ? out.reason : out.kind
    }
    assert.equal(reasonOf({ content: 'x\r\n--B--' }), 'boundary_collision')
    assert.equal(reasonOf({ content: Buffer.from('--B') }), 'boundary_collision')
    assert.equal(reasonOf({ contentType: 'text/plain\r\nX: 1' }), 'invalid_part_header')
  })

  test('the stamp names a non-ASCII carrier exactly on every byte-staged body', () => {
    const name = 'jetón'
    const multi = encodeWireMultipart(
      [
        { name, contentType: 'text/plain', content: 'v' },
        { name: 'f', contentType: 'image/png', content: Buffer.from([0xff, 0x00]) },
      ],
      'B',
    )
    assert.ok(multi.kind === 'encoded')
    for (const [contentType, after] of [
      [JSON_TYPE, `{"${name}":"v"}`],
      [FORM, `${encodeURIComponent(name)}=v`],
      ['multipart/form-data; boundary=B', multi.body],
    ] as const) {
      const stamp = stampWireCsrfBinding({
        jar: { cookies: new Map() } as unknown as SessionJar,
        token: { value: 'v', sourceKind: 'json', detectedName: name, updatedAt: 0 },
        ...{ injectedHeaderName: null, headerValue: 'v', carrierField: name },
        ...{ outgoingCookies: new Map(), vaultCookies: new Map(), literalPlaceholderCarriers: [] },
        before: { body: undefined, multipartParts: undefined, contentType },
        after: { body: Buffer.from(after), multipartParts: undefined, contentType },
      })
      assert.ok(
        stamp?.bodyFields.some(f => f.name === name && f.kind === 'carrier'),
        contentType,
      )
    }
  })
})
