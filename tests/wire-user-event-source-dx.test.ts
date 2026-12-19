/**
 * Wire Codecs R2 Pack 2 (Rung 1, < 5s, loopback stub only): `new user.EventSource(url)` is the standard `EventSource`
 * over that persona's brokered `user.fetch`:
 *   - it sends ONE request as the persona (`Accept: text/event-stream`) and replays the captured stream with WHATWG
 *     semantics: `open`, `message` / named events (multi-line `data`, `id` -> `lastEventId`, comments ignored, a block the
 *     stream cut off discarded), then the end of the stream (`readyState` 2 + one `error`, never a reconnect);
 *   - `close()` inside a listener stops the replay; `addEventListener(type, fn, { once })` fires once, ordered against
 *     `onmessage` by registration (DOM event-handler ordering);
 *   - a non-200 / non-`text/event-stream` response fails the connection (no `open`, no events, `CLOSED` + `error`);
 *   - an unparsable URL throws `SyntaxError` at construction; a listener that throws fails the round (never swallowed).
 *
 * Defensive QA verification only: benign fixture requests against a stub transport; no real target is reached.
 */
import assert from 'node:assert/strict'
import { describe, test } from 'node:test'
import type { RuntimeHttpResponse } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/index.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const ORIGIN = 'http://127.0.0.1:9'
const SSE = { 'content-type': 'text/event-stream; charset=utf-8' }

const ROUTES: Record<string, RuntimeHttpResponse> = {
  '/events': {
    status: 200,
    headers: SSE,
    body:
      '﻿: keep-alive comment\n' +
      'data: first\n\n' +
      'id: 7\nevent: update\ndata: line one\ndata: line two\n\n' +
      'retry: 10\ndata:no-space\r\n\r\n' +
      'data: cut off by the capture',
  },
  '/json': { status: 200, headers: { 'content-type': 'application/json' }, body: '{"a":1}' },
  '/denied': { status: 403, headers: SSE, body: 'data: never\n\n' },
}

function stubHost() {
  const sent: { persona: string | null; path: string; accept: string | undefined }[] = []
  const send = async (
    persona: string | null,
    req: { url: string; headers?: Record<string, string> },
  ): Promise<RuntimeHttpResponse> => {
    const path = new URL(req.url).pathname
    sent.push({ persona, path, accept: req.headers?.['accept'] })
    return ROUTES[path] ?? { status: 404, headers: {}, body: '' }
  }
  const host = createCodingProveHost({
    ...proveHostTestPorts(),
    runId: 'user-event-source',
    targetOrigin: ORIGIN,
    personas: attestedPersonas([
      { id: 'alice', tenant: 't1', role: 'user', authenticated: true, routingHeaders: {} },
    ]),
    send,
  })
  return { host, sent }
}

const ALICE = `const alice = kovo.users.all.find(u => u.id === 'alice')`
/** Collects every event a fresh `alice.EventSource(url)` dispatches until the stream ends (`error`). */
const collect = (url: string, extra = '') => `
  ${ALICE}
  const es = new alice.EventSource(${JSON.stringify(url)})
  const states = [es.readyState]
  const seen = []
  ${extra}
  return await new Promise(resolve => {
    es.onopen = e => { seen.push(['open', e.type]); states.push(es.readyState) }
    es.onmessage = e => seen.push(['message', e.data, e.lastEventId, e.origin])
    es.addEventListener('update', e => seen.push([e.type, e.data, e.lastEventId]))
    es.onerror = e => { states.push(es.readyState); resolve({ seen, states, url: es.url, type: e.type }) }
  })
`

describe('user.EventSource replays one captured stream with standard semantics', () => {
  test('open, message / named events, then CLOSED + error; one Accept: text/event-stream request as the persona', async () => {
    const { host, sent } = stubHost()
    const out = await host.runExploreScript({ script: collect('/events') })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    assert.deepEqual(out.returnValue, {
      seen: [
        ['open', 'open'],
        ['message', 'first', '', ORIGIN],
        ['update', 'line one\nline two', '7'],
        ['message', 'no-space', '7', ORIGIN],
      ],
      states: [0, 1, 2],
      url: `${ORIGIN}/events`,
      type: 'error',
    })
    assert.deepEqual(sent, [{ persona: 'alice', path: '/events', accept: 'text/event-stream' }])
  })

  test('close() in a listener stops the replay; a { once } listener fires once', async () => {
    const { host } = stubHost()
    const out = await host.runExploreScript({
      script: `
        ${ALICE}
        const es = new alice.EventSource('/events')
        const got = []
        es.addEventListener('message', e => got.push('once:' + e.data), { once: true })
        es.onmessage = e => { got.push(e.data); if (e.data === 'no-space') es.close() }
        es.onerror = () => got.push('error')
        await (await alice.fetch('/json')).text()
        await (await alice.fetch('/json')).text()
        return [got, es.readyState]
      `,
    })
    assert.equal(out.ok, true, JSON.stringify(out.error))
    // DOM ordering: the { once } listener registered before onmessage was first set runs first.
    assert.deepEqual(out.returnValue, [['once:first', 'first', 'no-space'], 2])
  })

  test('a non-200 or non-event-stream response fails the connection: no open, no events, CLOSED + error', async () => {
    for (const path of ['/denied', '/json']) {
      const { host } = stubHost()
      const out = await host.runExploreScript({ script: collect(path) })
      assert.equal(out.ok, true, JSON.stringify(out.error))
      assert.deepEqual(out.returnValue, {
        seen: [],
        states: [0, 2],
        url: `${ORIGIN}${path}`,
        type: 'error',
      })
    }
  })

  test('an unparsable URL throws SyntaxError; a throwing listener fails the round instead of being swallowed', async () => {
    const { host, sent } = stubHost()
    const bad = await host.runExploreScript({
      script: `${ALICE}\ntry { new alice.EventSource('http://[bad') } catch (e) { return [e.name, e instanceof SyntaxError] }`,
    })
    assert.equal(bad.ok, true, JSON.stringify(bad.error))
    assert.deepEqual(bad.returnValue, ['SyntaxError', true])
    assert.deepEqual(sent, [])
    const thrown = await host.runExploreScript({
      script: `
        ${ALICE}
        const es = new alice.EventSource('/events')
        es.onmessage = () => { throw new Error('listener-boom') }
        await (await alice.fetch('/json')).text()
        await (await alice.fetch('/json')).text()
      `,
    })
    assert.equal(thrown.ok, false)
    assert.match(JSON.stringify(thrown.error), /listener-boom/)
  })
})
