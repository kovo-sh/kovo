/**
 * Web Platform type compat at run time (Rung 1, < 5s, loopback stub only): what `kovo.d.ts` now lets a script annotate
 * with the DOM types (`Response`, `RequestInit`, `Headers`, `EventListener`) behaves as the standard says in the round
 * realm:
 *   - `res.body` is a one-shot byte `ReadableStream` (default / BYOB readers, async iteration, `tee`, `cancel`) and
 *     `res.bodyUsed` turns true once it is read; the async readers stay repeatable; a null-body status has `body: null`;
 *   - `res.formData()` parses multipart / url-encoded bodies natively and rejects a non-form body with a TypeError;
 *   - `res.headers` is an immutable fetch `Headers` (`append` throws TypeError), iterable, whose `entries()` is an array
 *     that is also an iterator;
 *   - `user.fetch(url, init)` takes a realm `Headers`, pairs, records and every byte / form body byte-exact;
 *     `redirect: 'error'` rejects a 3xx with a TypeError; a `ReadableStream` body is refused, never sent as `{}`;
 *   - `user.EventSource` listeners may be `{ handleEvent }` objects, keyed by (listener, capture), and every event
 *     carries the standard read-only event fields.
 *
 * Defensive QA verification only: benign fixture requests against a stub transport; no real target is reached.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RuntimeHttpResponse } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const BOUNDARY = 'xYzBoundary'
const MULTIPART =
  `--${BOUNDARY}\r\nContent-Disposition: form-data; name="a"\r\n\r\n1\r\n` +
  `--${BOUNDARY}\r\nContent-Disposition: form-data; name="f"; filename="n.txt"\r\n` +
  `Content-Type: text/plain\r\n\r\nhello\r\n--${BOUNDARY}--\r\n`

const ROUTES: Record<string, RuntimeHttpResponse> = {
  '/json': {
    status: 200,
    headers: { 'content-type': 'application/json', 'x-b': '2' },
    body: '{"a":1}',
  },
  '/empty': { status: 204, headers: {}, body: '' },
  '/multipart': {
    status: 200,
    headers: { 'content-type': `multipart/form-data; boundary=${BOUNDARY}` },
    body: MULTIPART,
  },
  '/urlencoded': {
    status: 200,
    headers: { 'content-type': 'application/x-www-form-urlencoded' },
    body: 'a=1&b=two+words',
  },
  '/moved': { status: 302, headers: { location: '/json' }, body: '' },
  '/events': {
    status: 200,
    headers: { 'content-type': 'text/event-stream' },
    body: 'event: msg\ndata: one\n\n',
  },
}

interface Sent {
  readonly method: string
  readonly path: string
  readonly headers: Readonly<Record<string, string>>
  readonly bytes: string
  readonly multipart: string
}

function stubHost() {
  const sent: Sent[] = []
  const send = Object.assign(
    async (
      _persona: string | null,
      req: {
        method: string
        url: string
        headers?: Record<string, string>
        body?: string
        bodyBase64?: string
        multipartParts?: unknown
      },
    ): Promise<RuntimeHttpResponse> => {
      const path = new URL(req.url).pathname
      const bytes =
        req.bodyBase64 !== undefined
          ? Buffer.from(req.bodyBase64, 'base64').toString('hex')
          : Buffer.from(req.body ?? '', 'utf8').toString('hex')
      const multipart = JSON.stringify(req.multipartParts ?? null)
      sent.push({ method: req.method, path, headers: req.headers ?? {}, bytes, multipart })
      return ROUTES[path] ?? { status: 404, headers: {}, body: '' }
    },
    { byteBodies: true },
  )
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'web-platform-fetch-compat',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    send,
  })
  return { host, sent }
}

const ALICE = `const alice = kovo.users.all.find(u => u.id === 'alice')`

async function explore(script: string): Promise<{ value: unknown; sent: Sent[] }> {
  const { host, sent } = stubHost()
  const out = await host.runExploreScript({ script: `${ALICE}\n${script}` })
  assert.equal(out.ok, true, JSON.stringify(out.error))
  return { value: out.returnValue, sent }
}

describe('res.body / bodyUsed / formData() are the standard Response members', () => {
  test('body is a one-shot byte stream; bodyUsed flips on read; text() stays repeatable; 204 has body null', async () => {
    const { value } = await explore(`
      const r = await alice.fetch('/json')
      const before = [r.body !== null, r.bodyUsed, r.body.locked, String(r.body)]
      const reader = r.body.getReader()
      const first = await reader.read()
      const second = await reader.read()
      reader.releaseLock()
      const after = [new TextDecoder().decode(first.value), first.done, second.done, r.bodyUsed, r.body.locked]
      const again = await r.text()
      const c = r.clone()
      let iterated = ''
      for await (const chunk of c.body) iterated += new TextDecoder().decode(chunk)
      const [t1, t2] = (await alice.fetch('/json')).body.tee()
      const tees = [new TextDecoder().decode((await t1.getReader().read()).value), (await t2.getReader().read()).value.length]
      const byob = (await alice.fetch('/json')).body.getReader({ mode: 'byob' })
      const part = await byob.read(new Uint8Array(4))
      const rest = await byob.read(new Uint8Array(16))
      const end = await byob.read(new Uint8Array(16))
      const cancelled = await alice.fetch('/json')
      await cancelled.body.cancel()
      let locked = ''
      const held = await alice.fetch('/json')
      held.body.getReader()
      try { held.body.getReader() } catch (e) { locked = e.name }
      const empty = await alice.fetch('/empty')
      return { before, after, again, cloneUsed: c.bodyUsed, iterated, tees,
        byob: [new TextDecoder().decode(part.value), new TextDecoder().decode(rest.value), end.done],
        cancelled: [cancelled.bodyUsed, await cancelled.text()], locked, empty: [empty.body, empty.bodyUsed] }
    `)
    assert.deepEqual(value, {
      before: [true, false, false, '[object ReadableStream]'],
      after: ['{"a":1}', false, true, true, false],
      again: '{"a":1}',
      cloneUsed: true,
      iterated: '{"a":1}',
      tees: ['{"a":1}', 7],
      byob: ['{"a"', ':1}', true],
      cancelled: [true, '{"a":1}'],
      locked: 'TypeError',
      empty: [null, false],
    })
  })

  test('a response and its body stream log and cross into host capabilities without running script code', async () => {
    const { value } = await explore(`
      const r = await alice.fetch('/json')
      console.log('res', r)
      console.log('body', r.body)
      let added = 'frozen'
      try { Object.defineProperty(r.body, 'x', { get() { return 1 } }); added = 'added' } catch (e) { added = e.name }
      return [added, Object.isFrozen(r.body), await r.text()]
    `)
    assert.deepEqual(value, ['TypeError', true, '{"a":1}'])
  })

  test('formData() parses multipart and url-encoded bodies natively; a JSON body rejects with TypeError', async () => {
    const { value } = await explore(`
      const m = await (await alice.fetch('/multipart')).formData()
      const file = m.get('f')
      const u = await (await alice.fetch('/urlencoded')).formData()
      let refused = ''
      try { await (await alice.fetch('/json')).formData() } catch (e) { refused = e.name }
      return [m instanceof FormData, m.get('a'), file instanceof File, file.name, file.type, await file.text(),
        [...u.entries()], refused]
    `)
    assert.deepEqual(value, [
      true,
      '1',
      true,
      'n.txt',
      'text/plain',
      'hello',
      [
        ['a', '1'],
        ['b', 'two words'],
      ],
      'TypeError',
    ])
  })

  test('res.headers is an immutable, iterable fetch Headers whose entries() is an array and an iterator', async () => {
    const { value } = await explore(`
      const r = await alice.fetch('/json')
      const e = r.headers.entries()
      let appendErr = ''
      try { r.headers.append('x-c', '3') } catch (err) { appendErr = err.name }
      return { isArray: Array.isArray(e), next: e.next().value, rest: e.toArray(), spread: [...r.headers],
        keys: r.headers.keys().take(1).toArray(), json: JSON.stringify(r.headers.values()), appendErr,
        mapped: r.headers.entries().map(([k]) => k).join(',') }
    `)
    assert.deepEqual(value, {
      isArray: true,
      next: ['content-type', 'application/json'],
      rest: [['x-b', '2']],
      spread: [
        ['content-type', 'application/json'],
        ['x-b', '2'],
      ],
      keys: ['content-type'],
      json: '["application/json","2"]',
      appendErr: 'TypeError',
      mapped: 'content-type,x-b',
    })
  })
})

describe('user.fetch(url, init) takes a standard RequestInit', () => {
  test('Headers / pairs / record headers and byte / form / string bodies reach the wire as written', async () => {
    const { sent } = await explore(`
      const h = new Headers({ 'X-A': '1' })
      h.append('x-a', '2')
      h.set('content-type', 'application/grpc-web+proto')
      await alice.fetch('/h', { method: 'POST', headers: h, body: new Uint8Array([0, 0, 0, 0, 5]) })
      await alice.fetch('/p', { method: 'POST', headers: [['x-p', 'a'], ['X-P', 'b']], body: new Uint8Array([1, 2]).buffer })
      await alice.fetch('/q', { method: 'POST', body: new URLSearchParams({ q: 'x y' }) })
      const fd = new FormData()
      fd.append('k', 'v')
      await alice.fetch('/f', { method: 'POST', body: fd })
      await alice.fetch('/s', { method: 'POST', headers: { 'content-type': 'text/plain' }, body: 'plain' })
      return null
    `)
    const by = (path: string) => sent.find(s => s.path === path)!
    assert.equal(by('/h').headers['x-a'], '1, 2')
    assert.equal(by('/h').headers['content-type'], 'application/grpc-web+proto')
    assert.equal(by('/h').bytes, '0000000005')
    assert.equal(by('/p').headers['x-p'], 'a, b')
    assert.equal(by('/p').bytes, '0102')
    assert.equal(Buffer.from(by('/q').bytes, 'hex').toString(), 'q=x+y')
    assert.match(by('/f').multipart, /"name":"k"/)
    assert.match(by('/f').multipart, /"value":"v"/)
    assert.equal(Buffer.from(by('/s').bytes, 'hex').toString(), 'plain')
  })

  test("redirect: 'error' rejects a 3xx with TypeError; a ReadableStream body is refused, never sent", async () => {
    const { value, sent } = await explore(`
      const manual = await alice.fetch('/moved', { redirect: 'manual' })
      let redirectErr = ''
      try { await alice.fetch('/moved', { redirect: 'error' }) } catch (e) { redirectErr = e.name + ': ' + e.message }
      const ok = await alice.fetch('/json', { redirect: 'error' })
      const src = await alice.fetch('/json')
      let streamErr = 'sent'
      try { await alice.fetch('/stream', { method: 'POST', body: src.body }) } catch (e) { streamErr = e.name }
      let httpErr = 'sent'
      try { await kovo.http('alice', '/stream', { method: 'POST', body: src.body }) } catch (e) { httpErr = e.message }
      return [manual.status, redirectErr, ok.status, streamErr, httpErr]
    `)
    const [status, redirectErr, okStatus, streamErr, httpErr] = value as string[]
    assert.equal(status, 302)
    assert.match(redirectErr, /^TypeError: fetch failed: redirect mode is 'error'/)
    assert.equal(okStatus, 200)
    assert.equal(streamErr, 'TypeError')
    assert.notEqual(httpErr, 'sent')
    assert.equal(sent.filter(s => s.path === '/stream').length, 0)
  })
})

describe('user.EventSource listeners are DOM-shaped', () => {
  test('{ handleEvent } objects and functions both fire; capture keys a listener; events carry standard fields', async () => {
    const { value } = await explore(`
      const es = new alice.EventSource('/events')
      const seen = []
      const fn = ev => seen.push('fn:' + ev.data)
      es.addEventListener('msg', fn)
      es.addEventListener('msg', fn, true)
      es.removeEventListener('msg', fn, true)
      const obj = { tag: 'obj', handleEvent(ev) { seen.push(this.tag + ':' + ev.data) } }
      es.addEventListener('msg', obj, { once: true })
      es.addEventListener('msg', null)
      return await new Promise(resolve => {
        es.addEventListener('msg', ev => seen.push([ev.type, ev.target === es, ev.bubbles, ev.cancelable, ev.composed,
          typeof ev.timeStamp, ev.lastEventId, ev.origin]))
        es.onerror = ev => resolve({ seen, error: [ev.type, ev.target === es, ev.bubbles] })
      })
    `)
    assert.deepEqual(value, {
      seen: ['fn:one', 'obj:one', ['msg', true, false, false, false, 'number', '', ORIGIN]],
      error: ['error', true, false],
    })
  })
})
