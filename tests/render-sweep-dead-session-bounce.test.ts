/**
 * Rung-1 (<5s) guard: a login redirect that clears an already dead cookie is no sign-out, so the page it bounced from
 * stays in the render sweep of a viewer it serves; a page that ends a live session stays out and is reported unread.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import { nonceReflectionOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { runRenderTargetsOf } from '../src/server/verify/coding-prove/prove-run-render-targets.ts'
import { escapeHtml, renderSweepApp, verbatim, type AppAnswer } from './helpers/render-sweep-app.ts'

const CLEARED = 'sid=; Max-Age=0; Path=/'

/** Bob's expired cookie is bounced from `/comments`; his live session then loads it. The proof round never names it. */
async function prove(t: TestContext, print: (text: string) => string, signsOut = false) {
  let bio = 'plain bio'
  const { host, visits } = await renderSweepApp(t, {
    runId: 'render-sweep-dead-session-bounce',
    personas: ['alice', 'bob'],
    roundTimeoutMs: 10_000,
    answer: ({ method, path, cookie, body }): AppAnswer => {
      if (method === 'PATCH') {
        bio = String((JSON.parse(body) as { bio: unknown }).bio)
        return { status: 200, body: '{"ok":true}', headers: { 'content-type': 'application/json' } }
      }
      if (path === '/comments' && cookie.includes('sid=expired'))
        return { status: 302, body: '', headers: { location: '/login', 'set-cookie': CLEARED } }
      if (path === '/comments') return { status: 200, body: `<p>${print(bio)}</p>` }
      if (path === '/leave')
        return { status: 200, body: 'bye', headers: { 'clear-site-data': '"cookies"' } }
      return { status: 200, body: 'home' }
    },
  })
  const explored = await host.runExploreScript({
    script: `
  await kovo.user('bob').fetch('/comments', { headers: { cookie: 'sid=expired' }, redirect: 'manual' })
  await kovo.user('bob').fetch('/comments')
  ${signsOut ? "await kovo.user('bob').fetch('/leave')" : ''}`,
  })
  assert.equal(explored.ok, true, JSON.stringify(explored))
  assert.match(JSON.stringify(explored), /302/, 'the dead cookie was bounced')
  const out = await host.runProofScript({
    oracle: 'xss_stored',
    script: `
  const n = kovo.mint('browserExecNonce')
  await kovo.user('bob').fetch('/home')
  const bio = '<script>__kovoAttestExecution("' + n + '")</script>'
  await kovo.user('alice').fetch('/api/me', { method: 'PATCH', json: { bio } })`,
  })
  return { out, visits, seen: `visits=${JSON.stringify(visits)} out=${JSON.stringify(out)}` }
}

describe('render sweep: a dead session bounced to the login page', () => {
  it('TP twin: the page is still swept, and confirms', async t => {
    const { out, seen } = await prove(t, verbatim)
    assert.equal(out.confirmed, true, seen)
  })

  it('clean twin: the page escapes the input, so the round refutes with it read', async t => {
    const { out, visits, seen } = await prove(t, escapeHtml)
    assert.equal(out.confirmed, false, seen)
    assert.equal(visits.filter(v => v === 'bob /comments').length, 2, 'as the twin, then swept')
    if (out.confirmed === false) assert.equal(nonceReflectionOf(out), 'absent', seen)
  })

  it('a page that signed the viewer out is never opened, and is named unread', async t => {
    const { out, visits, seen } = await prove(t, escapeHtml, true)
    assert.equal(visits.includes('bob /leave'), false, seen)
    assert.equal(out.confirmed, false, seen)
    if (out.confirmed !== false) return
    assert.equal(nonceReflectionOf(out), 'unattested', seen)
    assert.match(JSON.stringify(out), /unreadPages=\[[^\]]*\/leave/)
  })
})

const ORIGIN = 'https://app.example'

interface Hop {
  readonly path: string
  readonly status?: number
  readonly actor?: string
  readonly cookie?: string
  readonly answerHeaders?: Readonly<Record<string, string>>
}

/** What `bob` may open after a write, over a log of GETs that each sent `sid` unless the hop says otherwise. */
function planOf(...hops: readonly Hop[]) {
  const log = new HostFactLog()
  hops.forEach((h, i) =>
    log.recordExchange({
      ...{ exchangeId: `x${i}`, origin: ORIGIN, method: 'GET', pathAndQuery: h.path },
      ...{ status: h.status ?? 200, actor: h.actor ?? 'bob' },
      requestHeaders: h.cookie === '' ? {} : { cookie: h.cookie ?? 'sid=live' },
      ...{ rawRequestBody: null, rawResponseBody: '<p>x</p>' },
      responseHeaders: { 'content-type': 'text/html', ...h.answerHeaders },
      ...{ startedAt: 10 * i + 1, endedAt: 10 * i + 2 },
    }),
  )
  const { urls, sessionEndUrls } = runRenderTargetsOf({
    ...{ log, round: [], viewer: 'bob' },
    write: { kind: 'sending', operationKey: 'POST /api/nodes' },
  })
  const paths = (all: readonly string[]) => all.map(u => u.replace(ORIGIN, ''))
  return { urls: paths(urls), sessionEndUrls: paths(sessionEndUrls) }
}

const REDIRECT_CLEARS = { status: 302, answerHeaders: { 'set-cookie': CLEARED } } as const
const OPENED = { urls: ['/p'], sessionEndUrls: [] }
const LEFT_OUT = { urls: [], sessionEndUrls: ['/p'] }

describe('runRenderTargetsOf: a redirect that cleared the session cookie', () => {
  it('is a bounce when the page served the viewer on that cookie, before or after', () => {
    const bounce = { path: '/p', cookie: 'sid=dead', ...REDIRECT_CLEARS }
    assert.deepEqual(planOf(bounce, { path: '/p' }), OPENED)
    assert.deepEqual(planOf({ path: '/p' }, bounce), OPENED)
    assert.deepEqual(planOf({ ...bounce, actor: 'alice' }, { path: '/p' }), OPENED)
  })

  it('is a sign-out when the only 2xx load came after it, with no session', () => {
    assert.deepEqual(
      planOf({ path: '/p', ...REDIRECT_CLEARS }, { path: '/p', cookie: '' }),
      LEFT_OUT,
    )
  })

  it('never takes back an end the wire states outright', () => {
    const clearSite = { 'clear-site-data': '"cookies"' }
    for (const end of [
      { path: '/p', status: 302, answerHeaders: clearSite },
      { path: '/p', answerHeaders: { 'set-cookie': CLEARED } },
    ])
      assert.deepEqual(planOf(end, { path: '/p' }), LEFT_OUT)
  })
})
