/**
 * Browser visits inside a lab fork, over real loopback sockets and (where the node has one) real Chromium: every hop of
 * a fork's page, the redirect hops Chromium sends through its proxy included, reaches that fork alone, on its own jar;
 * the page gets the exact upstream bytes; the visit guard still judges a fork's hops; and what a fork does not serve is
 * refused, never sent to the live target.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { once } from 'node:events'
import { request } from 'node:http'
import { before, describe, test, type TestContext } from 'node:test'
import { CANONICAL_LOGIN, type LoginUniverse } from '../src/server/broker-session-isolation.ts'
import {
  createCrossSiteLoopbackProxy,
  mintCrossSiteVirtualHost,
  openCrossSiteOrigin,
  crossSiteCanaryHandler,
} from '../src/server/boundary/browser/cross-site-proxy.ts'
import {
  buildPlaywrightChromiumLaunchOptions,
  launchPlaywrightChromium,
} from '../src/server/boundary/browser/launch.ts'
import { ScopedBrowser } from '../src/server/boundary/browser/scoped-browser.ts'
import type { PlaywrightBrowserLike } from '../src/server/boundary/browser/scoped-browser-types.ts'
import type { BrowserRequestGuard } from '../src/server/boundary/browser/wire-tap-request-guard.ts'
import type { EgressLoopbackProxy } from '../src/server/boundary/egress/gateway-types.ts'
import { browserRoutesIn } from '../src/server/boundary/egress/wire-target.ts'
import type { Grant } from '../src/server/boundary/transport/broker.ts'
import type { RuntimeForkDial } from '../src/server/core/ports/kovo-scan-runtime-http.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { acceptWsUpgrade } from './helpers/quirk-kit/quirks-wire.ts'
import { SealedRunBroker } from './helpers/sealed-run-broker.ts'
import { UNGUARDED_REQUESTS } from './helpers/unguarded-requests.ts'
import { makeLabGrant } from './v4-tier-helpers.ts'

process.env.KOVO_ALLOW_LOCAL_LAB = '1'

const BINARY = Buffer.from([0x00, 0xff, 0xfe, 0x80, 0xc3, 0x28])
/** `é` as ISO-8859-1: one byte that is no UTF-8 sequence. */
const LATIN1 = Buffer.from([0xe9])

interface Seen {
  readonly line: string
  readonly host: string
  readonly cookie: string
}

/** What the page's script does once loaded: every result comes back as a `/report` request of the page itself. */
const pageOf = (
  name: string,
  sibling: string,
): string => `<!doctype html><title>${name}</title><script>
const report = (what, value) => fetch('/report?' + new URLSearchParams({ what, value }))
const settle = p => p.then(() => 'reached', () => 'refused')
const socket = () => new Promise(done => {
  const ws = new WebSocket('ws://' + location.host + '/socket')
  ws.onopen = () => done('open')
  ws.onerror = () => done('refused')
});(async () => {
  const bytes = async path => [...new Uint8Array(await (await fetch(path)).arrayBuffer())].join('.')
  await report('binary', await bytes('/asset.bin'))
  await report('latin1', await bytes('/latin1.txt'))
  await report('sibling', await settle(fetch('${sibling}/other', { mode: 'no-cors' })))
  await report('socket', await socket())
})()</script>`

/** One copy of the app: `/enter` sets a cookie and redirects to the page. */
async function startCopy(t: TestContext, name: string, sibling = 'http://127.0.0.1:9') {
  const seen: Seen[] = []
  const { origin, server } = await listenDisposable(t, (req, res) => {
    const { host = '', cookie = '' } = req.headers
    seen.push({ line: `${req.method} ${req.url}`, host, cookie })
    const { pathname } = new URL(req.url ?? '/', origin)
    if (pathname === '/enter')
      return void res
        .writeHead(302, { location: '/home', 'set-cookie': `at=${name}; Path=/` })
        .end()
    if (pathname === '/asset.bin')
      return void res.writeHead(200, { 'content-type': 'application/octet-stream' }).end(BINARY)
    if (pathname === '/latin1.txt')
      return void res
        .writeHead(200, { 'content-type': 'text/plain; charset=iso-8859-1' })
        .end(LATIN1)
    if (pathname === '/home')
      return void res.writeHead(200, { 'content-type': 'text/html' }).end(pageOf(name, sibling))
    res.writeHead(200, { 'content-type': 'text/plain' }).end(name)
  })
  server.on('upgrade', (req, socket) => {
    seen.push({ line: `UPGRADE ${req.url}`, host: req.headers.host ?? '', cookie: '' })
    acceptWsUpgrade(req, socket, null)
    t.after(() => socket.destroy())
  })
  const lines = () => seen.map(s => s.line)
  const reports = () =>
    Object.fromEntries(
      lines()
        .filter(line => line.startsWith('GET /report?'))
        .map(line => new URL(line.slice(4), origin).searchParams)
        .map(q => [q.get('what'), q.get('value')]),
    )
  return { origin, seen, lines, reports }
}

const dialOf = (forkId: string, fork: string, live: string): RuntimeForkDial => ({
  forkId,
  loopbackOrigin: fork,
  canonicalOrigin: live,
})
const forkOf = (dial: RuntimeForkDial): LoginUniverse => ({ kind: 'fork', dial })

const launchBrowser = () =>
  launchPlaywrightChromium<PlaywrightBrowserLike>(
    buildPlaywrightChromiumLaunchOptions({ insecureNoSandbox: true }),
  )

let chromiumGap: string | null = null
before(async () => {
  try {
    await (await launchBrowser()).close()
  } catch (err) {
    chromiumGap = `no Playwright Chromium on this node: ${err instanceof Error ? err.message : String(err)}`
  }
})

function openBrowser(t: TestContext, live: string, sibling: string) {
  const broker = new SealedRunBroker({ rejectUnauthorized: false })
  const browser = new ScopedBrowser(broker, { launchBrowser })
  t.after(async () => {
    await browser.close()
    await broker.closeTransport()
  })
  const canRead = (o: string) => o === live || o === sibling
  const grant = makeLabGrant(live, { tier: 3, maxRpsPerOrigin: 1_000, canRead }) as unknown as Grant
  const runId = `run-${randomUUID()}`
  return (
    pathAndQuery: string,
    forkDial?: RuntimeForkDial,
    requestGuard: BrowserRequestGuard = UNGUARDED_REQUESTS,
  ) =>
    browser.visitPage(
      {
        ...{ origin: live, pathAndQuery, runId, session: 'r1', assignmentId: 'a1', requestGuard },
        ...{ timeoutMs: 15_000, ...(forkDial ? { forkDial } : {}) },
      },
      grant,
      AbortSignal.timeout(20_000),
    )
}

describe('a scoped browser visit inside a lab fork (real Chromium)', () => {
  test('two concurrent forks each serve their own page, and the live target gets nothing', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const other = await startCopy(t, 'other')
    const [live, one, two] = await Promise.all(
      ['live', 'fork-1', 'fork-2'].map(name => startCopy(t, name, other.origin)),
    )
    assert.ok(live && one && two)
    const visit = openBrowser(t, live.origin, other.origin)
    const dials = [
      dialOf('fork-1', one.origin, live.origin),
      dialOf('fork-2', two.origin, live.origin),
    ]
    const visits = await Promise.all(dials.map(dial => visit('/enter', dial)))
    for (const [i, fork] of [one, two].entries()) {
      const name = `fork-${i + 1}`
      assert.equal(
        visits[i]!.finalUrl,
        `${live.origin}/home`,
        'the page stays on the canonical URL',
      )
      assert.deepEqual(fork.lines().slice(0, 2), ['GET /enter', 'GET /home'])
      assert.ok(fork.seen.every(s => s.host === new URL(live.origin).host))
      const later = fork.seen.filter(s => s.line.startsWith('GET /report'))
      assert.ok(fork.lines().includes('UPGRADE /socket'), "the page's socket reaches its own fork")
      assert.ok(later.length > 0 && later.every(s => s.cookie === `at=${name}`), 'its own jar')
      assert.deepEqual(fork.reports(), {
        binary: [...BINARY].join('.'),
        latin1: [...LATIN1].join('.'),
        sibling: 'refused',
        socket: 'open',
      })
    }
    assert.deepEqual([live.seen, other.seen], [[], []])

    // TP twin: the same page on the live target reaches the granted sibling and its own socket, on the live jar.
    await visit('/enter')
    assert.equal(live.reports().sibling, 'reached')
    assert.equal(live.reports().socket, 'open')
    assert.equal(live.reports().binary, [...BINARY].join('.'))
    assert.ok(live.seen.every(s => s.cookie === '' || s.cookie === 'at=live'))
    assert.ok(other.lines().includes('GET /other'))
  })

  test('the visit guard judges a fork hop, and a dial with no forwarder never falls back', async t => {
    if (chromiumGap) return t.skip(chromiumGap)
    const [live, fork] = await Promise.all([startCopy(t, 'live'), startCopy(t, 'fork')])
    const visit = openBrowser(t, live.origin, live.origin)
    const asked: string[] = []
    const guard: BrowserRequestGuard = {
      kind: 'guarded',
      consult: ({ url }) => {
        asked.push(new URL(url).pathname)
        return url.endsWith('/home') ? 'abort' : 'proceed'
      },
    }
    await visit('/enter', dialOf('f', fork.origin, live.origin), guard).catch(() => undefined)
    assert.ok(asked.includes('/home'))
    assert.deepEqual(fork.lines(), ['GET /enter'])
    await assert.rejects(visit('/enter', dialOf('f', 'http://10.0.0.1:80', live.origin)), {
      message: /fork_dial_invalid/,
    })
    assert.deepEqual(live.seen, [])
  })
})

async function send(proxy: EgressLoopbackProxy, method: string, url: string) {
  const headers = { host: new URL(url).host, 'proxy-authorization': proxy.authorizationHeader }
  const req = request({ host: '127.0.0.1', port: proxy.port, method, path: url, headers }).end()
  // A hop the policy refuses is severed unanswered.
  const answered = once(req, 'response').then(
    ([res]) => res,
    () => null,
  )
  const res = await answered
  if (res === null) return 'severed'
  let body = ''
  for await (const chunk of res) body += String(chunk)
  return `${res.statusCode} ${body}`
}

describe('a cross-site session inside a lab fork', () => {
  test('its proxy serves the fork and the host document, judges writes, and refuses the rest', async t => {
    const [live, fork, other] = await Promise.all(
      ['live', 'fork', 'other'].map(name => startCopy(t, name)),
    )
    assert.ok(live && fork && other)
    const open = (universe: LoginUniverse) =>
      openCrossSiteOrigin(
        new URL(live.origin),
        mintCrossSiteVirtualHost(),
        {
          ...{ scheme: 'http:', universe, extraUpstreams: new Map() },
          ...{ wsCookies: { kind: 'unobserved' }, custody: { kind: 'read_only' } },
        },
        crossSiteCanaryHandler,
        AbortSignal.timeout(5_000),
      )
    const forked = await open(forkOf(dialOf('f', fork.origin, live.origin)))
    t.after(() => forked.close())
    assert.equal(await send(forked.proxy, 'GET', `${live.origin}/api`), '200 fork')
    assert.match(await send(forked.proxy, 'GET', `${forked.origin}/`), /^200 .*cross-site canary/)
    assert.equal(await send(forked.proxy, 'POST', `${live.origin}/api`), 'severed')
    assert.match(await send(forked.proxy, 'GET', `${other.origin}/api`), /^403 /)
    assert.deepEqual(fork.lines(), ['GET /api'])
    assert.deepEqual([live.seen, other.seen], [[], []])

    const canonical = await open(CANONICAL_LOGIN)
    t.after(() => canonical.close())
    assert.equal(await send(canonical.proxy, 'GET', `${live.origin}/api`), '200 live')
    assert.equal(fork.seen.length, 1)
  })

  test('the custody that judges live hops judges fork hops the same', async t => {
    const [live, fork] = await Promise.all([startCopy(t, 'live'), startCopy(t, 'fork')])
    for (const universe of [CANONICAL_LOGIN, forkOf(dialOf('f', fork.origin, live.origin))]) {
      const judged: string[] = []
      const proxy = await createCrossSiteLoopbackProxy(
        new URL(live.origin),
        browserRoutesIn(universe, new Map()),
        { kind: 'unobserved' },
        {
          kind: 'guarded',
          admit: async hop => {
            judged.push(hop.kind === 'request' ? `${hop.method} ${hop.url.href}` : hop.kind)
          },
        },
      )
      t.after(() => proxy.close())
      assert.match(await send(proxy, 'POST', `${live.origin}/api`), /^200 /)
      assert.deepEqual(judged, [`POST ${live.origin}/api`])
    }
    assert.deepEqual([live.lines(), fork.lines()], [['POST /api'], ['POST /api']])
  })
})
