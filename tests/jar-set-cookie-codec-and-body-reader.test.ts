/**
 * One Set-Cookie codec behind both cookie jars (persona bundle jar + request-broker session jar), and one capped body
 * reader behind both Layer-1 transports (HTTP/2 + proxied HTTP/1.1).
 */
import assert from 'node:assert/strict'
import { PassThrough } from 'node:stream'
import { describe, it } from 'node:test'
import { gzipSync } from 'node:zlib'
import { cookieCodec } from '../src/server/boundary/auth/auth-credential-codec.ts'
import { parseSetCookieHeaderEntries } from '../src/server/boundary/transport/broker-jar.ts'
import {
  type CappedResponseBody,
  readCappedResponseBody,
} from '../src/server/boundary/transport/transport-h2.ts'

const APP = new URL('https://app.northstar.example/api/login')
const FUTURE = 'Fri, 01 Jan 2100 00:00:00 GMT'
const PAST = 'Thu, 01 Jan 1970 00:00:00 GMT'

function brokerAction(line: string, url = APP) {
  const entries = parseSetCookieHeaderEntries({ 'set-cookie': [line] }, url)
  return entries.length ? entries[0]!.action : null
}

describe('shared Set-Cookie codec', () => {
  it('rejects public-suffix and foreign Domain scopes in both jars', () => {
    for (const line of [
      'sid=v; Domain=example',
      'sid=v; Domain=co.uk',
      'sid=v; Domain=evil.example',
      'sid=v; Domain=github.io',
    ]) {
      assert.equal(
        cookieCodec.parseSetCookieRecord(line, APP),
        null,
        `persona jar must ignore ${line}`,
      )
      assert.equal(brokerAction(line), null, `broker jar must ignore ${line}`)
    }
    const uk = new URL('https://shop.acme.co.uk/')
    assert.equal(cookieCodec.parseSetCookieRecord('sid=v; Domain=co.uk', uk), null)
    assert.equal(
      cookieCodec.parseSetCookieRecord('sid=v; Domain=acme.co.uk', uk)?.domain,
      '.acme.co.uk',
    )
  })

  it('degrades a Domain equal to a public-suffix or single-label request host to host-only', () => {
    const suffixHost = cookieCodec.parseSetCookie('sid=v; Domain=co.uk', new URL('https://co.uk/'))
    assert.equal(suffixHost?.hostOnly, true)
    for (const host of ['localhost', 'shop-0123abcd-web']) {
      const own = cookieCodec.parseSetCookie(
        `sid=v; Domain=${host}`,
        new URL(`http://${host}:3000/`),
      )
      assert.deepEqual([own?.hostOnly, own?.domain], [true, host])
    }
    // As in Chromium, nobody else may set one for `localhost`.
    const api = new URL('http://api.localhost:3000/')
    assert.equal(cookieCodec.parseSetCookie('sid=v; Domain=localhost', api), null)
  })

  it('lets Max-Age beat Expires in either order in both jars', () => {
    const live = `sid=v; Expires=${PAST}; Max-Age=60`
    assert.equal(brokerAction(live), 'set', 'positive Max-Age outranks a past Expires')
    assert.ok((cookieCodec.parseSetCookieRecord(live, APP)?.expires ?? 0) > Date.now())
    const dead = `sid=v; Max-Age=0; Expires=${FUTURE}`
    assert.equal(brokerAction(dead), 'delete')
    assert.equal(cookieCodec.parseSetCookieRecord(dead, APP)?.value, '')
  })

  it('ignores a non-integer Max-Age instead of treating it as an immediate deletion', () => {
    for (const line of ['sid=v; Max-Age=', 'sid=v; Max-Age=abc', 'sid=v; Max-Age=1e3']) {
      assert.equal(brokerAction(line), 'set', line)
      const parsed = cookieCodec.parseSetCookieRecord(line, APP)
      assert.equal(parsed?.value, 'v', line)
      assert.equal(parsed?.expires, undefined, line)
    }
  })

  it('rejects control characters in the cookie pair', () => {
    assert.equal(cookieCodec.parseSetCookie('s\0id=v', APP), null)
    assert.equal(cookieCodec.parseSetCookie('sid=v\r\nX: y', APP), null)
  })
})

function readFrom(
  chunks: readonly Buffer[],
  opts: { cap: number; gzip?: boolean; endWire?: boolean },
): Promise<CappedResponseBody> {
  const wire = new PassThrough()
  let done = false
  let complete = false
  let cancelled = 0
  const result = new Promise<CappedResponseBody>((resolve, reject) => {
    readCappedResponseBody({
      wire,
      exchange: { method: 'GET', status: 200 },
      headers: opts.gzip ? { 'content-encoding': 'gzip', 'content-length': '1' } : {},
      cap: opts.cap,
      wholeBodyMaxBytes: null,
      label: 'Loopback wire',
      isDone: () => done,
      wireComplete: () => complete,
      trailers: () => ({}),
      cancelWire: () => {
        cancelled += 1
        wire.destroy()
      },
      settle: body => {
        done = true
        resolve({ ...body, headers: { ...body.headers, 'x-cancelled': String(cancelled) } })
      },
      fail: err => {
        done = true
        reject(err)
      },
    })
  })
  for (const chunk of chunks) wire.write(chunk)
  if (opts.endWire === false) {
    wire.destroy()
  } else {
    complete = true
    wire.end()
  }
  return result
}

describe('shared capped body reader', () => {
  it('decodes gzip and strips the encoding headers', async () => {
    const out = await readFrom([gzipSync(Buffer.from('hello body'))], { cap: 1024, gzip: true })
    assert.equal(out.body, 'hello body')
    assert.equal(out.bodyTruncated, false)
    assert.equal(out.headers['content-encoding'], undefined)
    assert.equal(out.headers['content-length'], undefined)
  })

  it('settles a truncated body at the cap and cancels the wire', async () => {
    const out = await readFrom([Buffer.from('abcdef'), Buffer.from('ghij')], { cap: 8 })
    assert.equal(out.body, 'abcdefgh')
    assert.equal(out.bodyBytes, 8)
    assert.equal(out.bodyTruncated, true)
    assert.equal(out.headers['x-cancelled'], '1')
  })

  it('fails closed when the wire closes before the body completed', async () => {
    await assert.rejects(
      readFrom([Buffer.from('partial')], { cap: 1024, endWire: false }),
      /Loopback wire closed prematurely/,
    )
  })
})
