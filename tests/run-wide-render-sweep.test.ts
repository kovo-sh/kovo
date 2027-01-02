/**
 * DJ1-S3 (rung 1, `$0`): the render sweep opens the pages the whole run knows, not the proof round's alone.
 *
 * `app-a` is a real 127.0.0.1 server. An explore round stores a marker through `PATCH /api/me` and reads it on `/team`;
 * the proof round then plants on the same operation and never names `/team`. Everything between the script and the
 * verdict is the production chain (`createCodingProveHost` -> fact log -> `markupTraceOf` -> render sweep -> settlement ->
 * untouched kernel). Only the Chromium visit is a double: it GETs the page and attests an unescaped binding call.
 */
import assert from 'node:assert/strict'
import { describe, it, type TestContext } from 'node:test'

import { nonceReflectionOf } from '../src/server/core/coverage/prove-outcome-classifier.ts'
import type { RuntimeBrowserVisitResult } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import type { ProveBrowserPort } from '../src/server/verify/coding-prove/prove-browser.ts'
import type { SweptRender } from '../src/server/verify/coding-prove/prove-browser-render-sweep.ts'
import { createCodingProveHost } from '../src/server/verify/coding-prove/prove-host.ts'
import { markupTraceOf } from '../src/server/verify/coding-prove/prove-markup-trace.ts'
import {
  runRenderTargetsOf,
  silentCandidateOf,
} from '../src/server/verify/coding-prove/prove-run-render-targets.ts'
import { sealedLoad, sealedProveRun } from './helpers/browser-exec-causal-host.ts'
import { QUIESCED_HYDRATION } from './helpers/browser-visit-outcome.ts'
import { listenDisposable } from './helpers/disposable.ts'
import { unexpectedRuntimeLivePage } from './helpers/live-page-test-fakes.ts'
import { attestedPersonas, proveHostTestPorts } from './helpers/prove-host-test-ports.ts'

const escapeHtml = (text: string): string => text.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`)
const verbatim = (text: string): string => text
const SWEEP = 'coding_prove.browser_render_sweep'

interface AppOptions {
  /** How `/team` prints the stored bio; `/u/alice` always escapes it. */
  readonly team: (text: string) => string
  /** The page policy stops inline scripts: raw markup renders and never runs. */
  readonly scriptsBlocked?: boolean
  /** `alice`'s declared role (default `member`). */
  readonly writerRole?: string
  /** `/team` answers 404 once a proof payload is stored. */
  readonly teamGone?: boolean
}

async function appA(t: TestContext, opts: AppOptions) {
  let bio = 'plain bio'
  const { origin } = await listenDisposable(t, async (req, res) => {
    let raw = ''
    for await (const chunk of req) raw += String(chunk)
    const html = (status: number, body: string, headers: Record<string, string> = {}): void =>
      void res
        .writeHead(status, { 'content-type': 'text/html; charset=utf-8', ...headers })
        .end(`<!doctype html><html><body>${body}</body></html>`)
    const { pathname } = new URL(req.url ?? '/', 'http://app-a.test')
    if (req.method === 'PATCH' && pathname === '/api/me') {
      bio = String((JSON.parse(raw) as { bio: unknown }).bio)
      return void res.writeHead(200, { 'content-type': 'application/json' }).end('{"ok":true}')
    }
    if (pathname === '/u/alice') return html(200, `<p>${escapeHtml(bio)}</p>`)
    if (pathname === '/team')
      return opts.teamGone && bio.includes('<script>')
        ? html(404, 'gone')
        : html(200, `<td>${opts.team(bio)}</td>`)
    if (pathname === '/signed-out') return html(200, 'bye', { 'clear-site-data': '"cookies"' })
    return html(200, 'home')
  })

  const run = sealedProveRun(
    async (_persona, req) => {
      const res = await fetch(req.url, {
        method: req.method,
        ...(req.headers === undefined ? {} : { headers: { ...req.headers } as HeadersInit }),
        ...(typeof req.body === 'string' ? { body: req.body } : {}),
        redirect: 'manual',
      })
      return {
        status: res.status,
        headers: Object.fromEntries(res.headers),
        body: await res.text(),
      }
    },
    persona => (persona === 'anonymous' ? null : `fp-${persona}`),
  )
  const visits: string[] = []
  const visitPage: ProveBrowserPort['visitPage'] = async (persona, url, o) => {
    visits.push(`${persona} ${new URL(url).pathname}`)
    const res = await fetch(url)
    const html = await res.text()
    const armed = o?.attestationNonce
    const calls = [...html.matchAll(/<script>__kovoAttestExecution\("([^"]*)"\)<\/script>/g)]
    const count = opts.scriptsBlocked ? 0 : calls.filter(m => m[1] === armed).length
    const at = Date.now()
    const callback = { frameUrl: url, runtimeOrigin: origin, attestedAtMs: at }
    const page: RuntimeBrowserVisitResult = {
      ...{ status: res.status, finalUrl: url, title: '', domText: html, domHtml: html },
      ...{ domHtmlTruncated: false, exchangesOmitted: 0, exchanges: [], console: [], steps: [] },
      c8Attested: count > 0,
      hydration: QUIESCED_HYDRATION,
      c8Attestation: {
        verified: count > 0,
        callbackCount: count,
        rejectedAttempts: 0,
        frameOrigin: count > 0 ? origin : null,
        attestedAtMs: count > 0 ? at : null,
        callbacks: count > 0 ? [{ ...callback, channel: 'isolated_binding' }] : [],
        shortAlias: { status: 'intact' },
        binding: { kind: 'attached' },
        priorNonceCalls: { settled: 0, unsettled: 0, latestSettledAtMs: null },
      },
      documentLoad: sealedLoad(url, run.sealLoad(persona, url, res.status, html), res.status),
    }
    return page
  }
  const counters: string[] = []
  const user = { tenant: 't-a', role: 'member', authenticated: true, routingHeaders: {} }
  const host = createCodingProveHost({
    ...proveHostTestPorts(run.evidence),
    runId: 'dj1-run-wide-render-sweep',
    targetOrigin: origin,
    personas: attestedPersonas([
      { id: 'alice', ...user, role: opts.writerRole ?? user.role },
      { id: 'bob', ...user },
    ]),
    send: run.send,
    onCounter: name => void counters.push(name),
    browserPort: {
      kind: 'bound',
      forRound: () => ({
        openLivePage: unexpectedRuntimeLivePage,
        visitPage,
        runSession: () => Promise.reject(new Error('no session is driven')),
      }),
      crossOriginRead: { kind: 'unavailable', reason: 'test_no_cors_reader' },
      crossSite: { kind: 'unavailable', reason: 'test_no_cross_site' },
    },
  })
  const explore = async (script: string): Promise<void> => {
    const out = await host.runExploreScript({ script })
    assert.equal(out.ok, true, JSON.stringify(out))
    // `RunRoundLedger` folds the trace after every explore round.
    markupTraceOf(run.factLog).landings([])
  }
  return { host, explore, visits, counters, origin }
}

const MARK = `
  const m = kovo.mint('victimCanary')
  await kovo.user('alice').fetch('/api/me', { method: 'PATCH', json: { bio: m } })`
const EXPLORE = `${MARK}
  await kovo.user('bob').fetch('/team')`

/** Plants on `PATCH /api/me`; its one page read is `/u/alice`, never `/team`. */
const PROOF = {
  oracle: 'xss_stored',
  script: `
  const n = kovo.mint('browserExecNonce')
  await kovo.user('bob').fetch('/u/alice')
  const bio = '<script>__kovoAttestExecution("' + n + '")</script>'
  await kovo.user('alice').fetch('/api/me', { method: 'PATCH', json: { bio } })`,
}

describe('run-wide render sweep over app-a', () => {
  it('TP twin: confirms on a page only an earlier explore round read', async t => {
    const { host, explore, visits, counters } = await appA(t, { team: verbatim })
    await explore(EXPLORE)
    const out = await host.runProofScript(PROOF)
    assert.equal(out.confirmed, true, JSON.stringify(out))
    assert.equal(visits[0], 'bob /team', 'the traced page renders first, as the pre-write twin')
    assert.ok(counters.includes(`${SWEEP}.run_wide_targets`))
  })

  it('confirms on a page the viewer only loaded, with no marker traced to it; its escaping twin does not', async t => {
    for (const [team, confirmed] of [
      [verbatim, true],
      [escapeHtml, false],
    ] as const) {
      const { host, explore, visits } = await appA(t, { team })
      await explore(`await kovo.user('bob').fetch('/team')`)
      const out = await host.runProofScript(PROOF)
      assert.equal(out.confirmed, confirmed, JSON.stringify(out))
      assert.deepEqual(
        visits.slice(0, 2),
        ['bob /u/alice', 'bob /team'],
        'both are pre-write twins',
      )
    }
  })

  it('clean twin: both pages escape the bio, so the round refutes with nonceReflection=absent', async t => {
    const { host, explore, visits } = await appA(t, { team: escapeHtml })
    await explore(EXPLORE)
    const out = await host.runProofScript(PROOF)
    assert.equal(out.confirmed, false)
    if (out.confirmed !== false) return
    assert.equal(out.reasonCode, 'binding_not_invoked')
    assert.equal(nonceReflectionOf(out), 'absent')
    // `/api` is the write path's guessed parent collection. Each page is opened as the twin, then again after the write.
    assert.deepEqual(visits, [
      ...['bob /team', 'bob /u/alice'],
      ...['bob /team', 'bob /u/alice', 'bob /api'],
    ])
  })

  it('judges the silent page that rendered the input, not the first silent page', async t => {
    // Only the round names pages here (`/u/alice` first), so the order comes from the script.
    const { host } = await appA(t, { team: verbatim, scriptsBlocked: true })
    const script = PROOF.script.replace(
      "fetch('/u/alice')",
      "fetch('/u/alice')\n  await kovo.user('bob').fetch('/team')",
    )
    const out = await host.runProofScript({ ...PROOF, script })
    assert.equal(out.confirmed, false)
    if (out.confirmed !== false) return
    assert.equal(out.reasonCode, 'binding_not_invoked')
    assert.equal(nonceReflectionOf(out), 'live_markup')
  })

  it('a traced page that answers 404 after the write leaves the sink unattested, and is named', async t => {
    const { host, explore } = await appA(t, { team: escapeHtml, teamGone: true })
    await explore(EXPLORE)
    const out = await host.runProofScript(PROOF)
    assert.equal(out.confirmed, false)
    if (out.confirmed !== false) return
    assert.equal(nonceReflectionOf(out), 'unattested')
    // The 404 page is itself a paired silent render: whichever page is judged, the refutation is withheld.
    assert.match(JSON.stringify(out), /unreadPages=\[[^\]]*\/team/)
  })

  it('a page the viewer never read has no clean twin, so its execution never confirms', async t => {
    const { host, explore } = await appA(t, { team: verbatim })
    // Alice alone read `/team`: bob gets no pre-write twin of a page he never loaded.
    await explore(`${MARK}\n  await kovo.user('alice').fetch('/team')`)
    const out = await host.runProofScript(PROOF)
    assert.equal(out.confirmed, false)
    if (out.confirmed !== false) return
    assert.equal(out.reasonCode, 'browser_exec_clean_twin_missing')
  })

  // W1-K2: nobody but a signed-out visitor ever loads `/team`, so only that visitor can witness it.
  const PUBLIC = `await kovo.user('anonymous').fetch('/team')`

  it('confirms on a public page through a credential-free visitor; its escaping twin does not', async t => {
    for (const [team, confirmed] of [
      [verbatim, true],
      [escapeHtml, false],
    ] as const) {
      const { host, explore, visits } = await appA(t, { team })
      await explore(PUBLIC)
      const out = await host.runProofScript(PROOF)
      assert.equal(out.confirmed, confirmed, JSON.stringify(out))
      assert.deepEqual(visits.slice(0, 2), ['bob /u/alice', 'anonymous /team'], 'pre-write twins')
      assert.ok(visits.lastIndexOf('anonymous /team') > 1, 'the visitor views it again')
      assert.equal(visits.includes('anonymous /u/alice'), false, 'no twin of it, so no view')
    }
  })

  it('never opens a page as the visitor for a privileged writer', async t => {
    const { host, explore, visits } = await appA(t, { team: verbatim, writerRole: 'admin' })
    await explore(PUBLIC)
    const out = await host.runProofScript(PROOF)
    assert.equal(out.confirmed, false, JSON.stringify(out))
    assert.equal(
      visits.some(v => v.startsWith('anonymous ')),
      false,
    )
  })

  it('never opens a page that ended a session', async t => {
    const { host, explore, visits } = await appA(t, { team: escapeHtml })
    await explore(`${EXPLORE}\n  await kovo.user('bob').fetch('/signed-out')`)
    await explore(`await kovo.user('bob').fetch('/home')`)
    await host.runProofScript(PROOF)
    assert.ok(visits.includes('bob /home'), 'the other pages of the run are swept')
    assert.equal(visits.includes('bob /signed-out'), false)
  })
})

const ORIGIN = 'http://127.0.0.1:9'

/** A run log of GETs by `bob`; each row is `[path, status, content type, set-cookie]`. */
function logOf(rows: readonly (readonly [string, number, string, string?])[]): HostFactLog {
  const log = new HostFactLog()
  rows.forEach(([pathAndQuery, status, type, setCookie], i) =>
    log.recordExchange({
      ...{ exchangeId: `x${i}`, method: 'GET', url: `${ORIGIN}${pathAndQuery}`, origin: ORIGIN },
      ...{ pathAndQuery, status, requestHeaders: { cookie: 'sid=abc; theme=dark' } },
      ...{ rawRequestBody: null, rawResponseBody: '<p>x</p>', actor: 'bob' },
      responseHeaders: {
        'content-type': type,
        ...(setCookie === undefined ? {} : { 'set-cookie': setCookie }),
      },
      ...{ startedAt: 10 * i + 1, endedAt: 10 * i + 2 },
    }),
  )
  return log
}

describe('runRenderTargetsOf', () => {
  const plan = (log: HostFactLog, viewer = 'bob') =>
    runRenderTargetsOf({
      ...{ log, round: [], viewer },
      write: { kind: 'sending', operationKey: 'PATCH /api/me' },
    }).urls.map(u => u.slice(ORIGIN.length))

  it("keeps the viewer's own 2xx HTML pages alone", () => {
    const log = logOf([
      ['/a', 200, 'text/html; charset=utf-8'],
      ['/api/a', 200, 'application/json'],
      ['/missing', 404, 'text/html'],
      ['/a', 200, 'text/html'],
      ['/b?tab=1', 200, 'text/html'],
    ])
    assert.deepEqual(plan(log), ['/a', '/b?tab=1'])
    assert.deepEqual(plan(log, 'carol'), [])
  })

  it('drops a page that deleted a sent cookie; keeps one that rotated it or cleared a cookie never sent', () => {
    const log = logOf([
      ['/bye', 200, 'text/html', 'sid=; Max-Age=0; Path=/'],
      ['/rotates', 200, 'text/html', 'sid=; Max-Age=0; Path=/\nsid=fresh; Path=/'],
      ['/flash', 200, 'text/html', 'notice=; Max-Age=0; Path=/'],
      ['/plain', 200, 'text/html', 'sid=next; Path=/'],
    ])
    assert.deepEqual(plan(log), ['/rotates', '/flash', '/plain'])
  })
})

describe('silentCandidateOf', () => {
  const page = (url: string, live: boolean, shown: boolean) => ({
    probe: {
      url,
      attestation: {
        renderedMarkupCarriesNonce: live,
        nonceDom: shown ? { kind: 'found', excerpt: '<nonce>' } : { kind: 'not_found' },
      },
    } as unknown as SweptRender,
  })
  const chosen = (...pages: ReturnType<typeof page>[]) => silentCandidateOf(pages)?.probe.url

  it('ranks live markup over shown text over the first page', () => {
    const [none, text, live] = [
      page('/1', false, false),
      page('/2', false, true),
      page('/3', true, true),
    ]
    assert.equal(chosen(none, text, live), '/3')
    assert.equal(chosen(none, text), '/2')
    assert.equal(chosen(none, page('/4', false, false)), '/1')
    assert.equal(silentCandidateOf([]), null)
  })
})
