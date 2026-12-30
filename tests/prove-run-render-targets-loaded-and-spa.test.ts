/**
 * Which pages a render sweep opens for a stored write, over a real `HostFactLog`: the viewer's own loaded pages get a
 * pre-write twin, and a marker that landed in a JSON answer names the page whose script fetched it. Selecting targets
 * folds the newest exchanges into the trace and never cuts an excerpt the vault's secrets did not redact.
 */
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { HostFactLog } from '../src/server/host-fact-log.ts'
import { markupTraceOf } from '../src/server/verify/coding-prove/prove-markup-trace.ts'
import { runRenderTargetsOf } from '../src/server/verify/coding-prove/prove-run-render-targets.ts'

const ORIGIN = 'https://app.example'
const SEED = `kovo_exp_${'ab12'.repeat(8)}`

interface Hop {
  readonly path: string
  readonly method?: string
  readonly actor?: string
  readonly status?: number
  readonly type?: string
  readonly body?: string
  readonly answer?: string
  readonly referer?: string
  readonly answerHeaders?: Readonly<Record<string, string>>
}

function runOf(...hops: readonly Hop[]) {
  const log = new HostFactLog()
  let n = 0
  const send = (h: Hop): void => {
    n += 1
    log.recordExchange({
      ...{ exchangeId: `x${n}`, origin: ORIGIN, method: h.method ?? 'GET', pathAndQuery: h.path },
      ...{ status: h.status ?? 200, actor: h.actor ?? 'bob' },
      requestHeaders: {
        ...{ 'content-type': 'application/json', cookie: 'sid=abc' },
        ...(h.referer === undefined ? {} : { Referer: h.referer }),
      },
      ...{ rawRequestBody: h.body ?? null, rawResponseBody: h.answer ?? '<p>x</p>' },
      responseHeaders: { 'content-type': h.type ?? 'text/html', ...h.answerHeaders },
      ...{ startedAt: 10 * n + 1, endedAt: 10 * n + 2 },
    })
  }
  hops.forEach(send)
  const plan = (viewer = 'bob') => {
    const { urls, twinUrls, standInUrls } = runRenderTargetsOf({
      ...{ log, round: [], viewer },
      write: { kind: 'sending', operationKey: 'POST /api/nodes' },
    })
    const paths = (all: readonly string[]) => all.map(u => u.replace(ORIGIN, ''))
    return { urls: paths(urls), twinUrls: paths(twinUrls), standInUrls: paths(standInUrls) }
  }
  return { log, send, plan }
}

const WRITE: Hop = {
  ...{ path: '/api/nodes', method: 'POST', actor: 'alice', type: 'application/json' },
  ...{ body: JSON.stringify({ title: SEED }), answer: '{"ok":true}' },
}
const JSON_READ: Hop = {
  ...{ path: '/api/nodes', type: 'application/json' },
  answer: JSON.stringify({ items: [{ title: SEED }] }),
}
const DOCUMENTS = '/admin/documents'
/** Every page is swept and gets a twin; only the traced ones may stand in for another record of their template. */
const both = (paths: readonly string[], standInUrls: readonly string[] = []) => ({
  ...{ urls: paths, twinUrls: paths, standInUrls },
})

describe('runRenderTargetsOf: pages the viewer loaded', () => {
  it('each one is swept and gets a pre-write twin; another viewer gets neither', () => {
    const { plan } = runOf({ path: '/admin/users' }, { path: '/admin/users?page=2' })
    assert.deepEqual(plan(), both(['/admin/users', '/admin/users?page=2']))
    assert.deepEqual(plan('carol'), both([]))
  })

  it('a page that ended a session, failed, or is no HTML stays out of both lists', () => {
    const { plan } = runOf(
      { path: '/admin/users' },
      { path: '/logout', answerHeaders: { 'clear-site-data': '"cookies"' } },
      { path: '/bye', answerHeaders: { 'set-cookie': 'sid=; Max-Age=0; Path=/' } },
      { path: '/gone', status: 404 },
      { path: '/api/users', type: 'application/json', answer: '[]' },
    )
    assert.deepEqual(plan(), both(['/admin/users']))
  })
})

describe('runRenderTargetsOf: a marker that landed in a JSON answer', () => {
  it('puts the page whose script fetched it first, for the sweep and the twin', () => {
    const { plan } = runOf({ path: '/home' }, { path: DOCUMENTS }, WRITE, {
      ...JSON_READ,
      referer: `${ORIGIN}${DOCUMENTS}`,
    })
    assert.deepEqual(plan(), both([DOCUMENTS, '/home'], [DOCUMENTS]))
    // Carol never loaded the page: it is swept as her, with no twin of a page she did not read.
    assert.deepEqual(plan('carol'), { urls: [DOCUMENTS], twinUrls: [], standInUrls: [] })
  })

  // Read as carol, who loaded no page: only the trace can name one.
  for (const [name, hops, referer] of [
    ['another origin', [{ path: DOCUMENTS }], `https://other.example${DOCUMENTS}`],
    ['a page the run never saw', [], `${ORIGIN}${DOCUMENTS}`],
    ['a JSON answer', [{ path: DOCUMENTS, type: 'application/json' }], `${ORIGIN}${DOCUMENTS}`],
    ['a failed page', [{ path: DOCUMENTS, status: 403 }], `${ORIGIN}${DOCUMENTS}`],
    [
      'a page that ended a session',
      [{ path: DOCUMENTS, answerHeaders: { 'clear-site-data': '"cookies"' } }],
      `${ORIGIN}${DOCUMENTS}`,
    ],
    ['no URL', [{ path: DOCUMENTS }], 'about'],
    ['nothing', [{ path: DOCUMENTS }], undefined],
  ] as const satisfies readonly (readonly [string, readonly Hop[], string | undefined])[])
    it(`names no page when the Referer is ${name}`, () => {
      const read = referer === undefined ? JSON_READ : { ...JSON_READ, referer }
      assert.deepEqual(runOf(...hops, WRITE, read).plan('carol'), both([]))
    })
})

describe('runRenderTargetsOf folds the trace itself', () => {
  const secret = 'Zx81kQp0Lm42Vt77'
  const page: Hop = { path: '/board', answer: `<p>${secret}</p><p>${SEED}</p>` }

  it('sees landings recorded since the last explore round', () => {
    const { log, send, plan } = runOf(WRITE)
    assert.deepEqual(markupTraceOf(log).landings([]), [])
    send(page)
    assert.deepEqual(plan('carol').urls, ['/board'])
  })

  it('leaves the excerpt to the reader that holds the secrets, and shows each landing once', () => {
    const { log, plan } = runOf(WRITE, page)
    plan()
    const vault = [{ name: 'session', value: secret, placeholder: '[session]' }]
    const landings = markupTraceOf(log).landings(vault)
    assert.equal(landings.length, 1)
    assert.equal(landings[0]!.excerpt.includes('[mint]'), true)
    assert.equal(landings[0]!.excerpt.includes(secret), false)
    plan()
    assert.equal(markupTraceOf(log).landings(vault).length, 1)
  })
})
