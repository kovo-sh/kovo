/**
 * Discovery seams F1 / F5 (Rung 1, `$0`, < 5s): received HTML and `3xx` answers as raw host facts.
 *   F1: the forms and links of archived bodies and browser frames reach `/kovo-shared/html-affordances.jsonl`; only
 *       state-changing form operations become owed routes, and nothing opens a lead;
 *   F5: every `3xx` shows its scrubbed `Location`, and a write only ever redirected stays in `redirected_writes`.
 * The E2E drives the PRODUCTION engine, broker and prove host; only the LLM provider and the loopback target are fixtures.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

import { openBrowserScratchVisit } from '../src/server/boundary/browser/har-scratch-sink.ts'
import { redirectLocationTemplateOf } from '../src/server/core/http/redirect-location.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  HTML_AFFORDANCES_FILE,
  type HtmlAffordance,
} from '../src/server/engine/coding-swarm/html-affordance-indexer.ts'
import { renderRouteLedgerDiff } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { proveDispositionOf } from '../src/server/engine/coding-swarm/prove-rejection-disposition.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import {
  SwarmRouteLedger,
  type WireAnomaly,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { ProveExploreExchange } from '../src/server/verify/coding-prove/prove-explore.ts'
import { type HopSpec, tappedHop } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TARGET = 'http://app-a.test'

function harness(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'disc-f1-f5-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const scratchDir = join(root, 'scratch')
  const plane = join(root, 'shared')
  mkdirSync(join(scratchDir, 'exchanges'), { recursive: true })
  const shared = { dir: plane, containerDir: '/kovo-shared' }
  const counters: Record<string, number> = {}
  const posted: WireAnomaly[] = []
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: (n, d = 1) => void (counters[n] = (counters[n] ?? 0) + d),
    personas: [
      { id: 'alice', authenticated: true, tenant: 't1', role: 'admin' },
      { id: 'bob', authenticated: true, tenant: 't1', role: 'member' },
    ],
    onAnomaly: a => void posted.push(a),
  })
  let seq = 0
  /** One archived explore page, folded as its own round. */
  const page = (path: string, html: string, o: { type?: string; clipped?: boolean } = {}) => {
    const stem = `r${(seq += 1)}-e1`
    writeFileSync(join(scratchDir, 'exchanges', `${stem}.body`), html)
    const exchange: ProveExploreExchange = {
      ...{ exchangeId: stem, persona: 'alice', method: 'GET', path, status: 200 },
      ...{ bytes: html.length, preview: '', bodyDigest: stem, foreignCanaryHits: [] },
      archive: {
        artifact: `/kovo-scratch/exchanges/${stem}.body`,
        meta: `/kovo-scratch/exchanges/${stem}.meta.json`,
        contentType: o.type ?? 'text/html; charset=utf-8',
        bodyBytes: html.length,
        bodyDigest: stem,
        bodyTruncated: o.clipped === true,
      },
    }
    return ledger.foldHtmlAffordances({ exchanges: [exchange], scratchDir, shared })
  }
  const rows = (): HtmlAffordance[] => {
    const file = join(plane, HTML_AFFORDANCES_FILE)
    if (!existsSync(file)) return []
    return readFileSync(file, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l) as HtmlAffordance)
  }
  const ops = () => rows().map(r => `${r.kind} ${r.method} ${r.pathTemplate}`)
  const hop = (persona: string, method: string, path: string, status: number, location?: string) =>
    tappedHop({
      ...{ url: `${TARGET}${path}`, persona, method, status, exchangeId: `x${(seq += 1)}` },
      ...(location === undefined ? {} : { location }),
    } satisfies HopSpec)
  const send = (...a: Parameters<typeof hop>) => ledger.recordHop(hop(...a))
  return { ledger, counters, posted, page, rows, ops, send, scratchDir, shared, plane }
}

describe('F1: received HTML becomes host facts', () => {
  test('write forms become owed routes; links and GET forms stay in the file; no lead opens', t => {
    const { ledger, posted, page, rows, ops } = harness(t)
    const shown = page(
      '/admin/users',
      `<a href="/help">h</a><a href="/users/7?tab=a&amp;next=%2Fx">u</a><a href="/users/8?next=1&tab=b">u</a>
       <a href="#top">t</a><a href="/app.css">c</a><a href="https://other.test/x">o</a><a href="mailto:a@b.test">m</a>
       <template><a href="/inert">i</a></template><!-- <a href="/comment">c</a> -->
       <form action="/search"><input name="q"></form>
       <form method="post" action="/admin/users/7/role"><input type="hidden" name="csrf" value="tok-secret">
         <select name="role"><option value="x"></select><button>Save</button></form>`,
    )
    assert.deepEqual(shown, {
      forms: 2,
      links: 2,
      clippedPages: 0,
      path: '/kovo-shared/html-affordances.jsonl',
    })
    assert.deepEqual(ops(), [
      'form GET /search',
      'form POST /admin/users/:id/role',
      'link GET /help',
      'link GET /users/:id',
    ])
    assert.deepEqual(rows()[1], {
      ...{ kind: 'form', method: 'POST', pathTemplate: '/admin/users/:id/role' },
      ...{ url: `${TARGET}/admin/users/7/role`, queryNames: [], dispatchPairs: [] },
      ...{ page: `${TARGET}/admin/users`, persona: 'alice', fields: ['csrf', 'role'] },
    })
    assert.ok(!JSON.stringify(rows()).includes('tok-secret'), 'names only, never a value')
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, ['POST /admin/users/:id/role'])
    assert.deepEqual(posted, [])
  })

  test('a write form is the unsent sibling of its live GET, and one send retires it', t => {
    const { ledger, page, send } = harness(t)
    send('alice', 'GET', '/items/7', 200)
    page('/items/7', '<form method=post><input name=title></form>')
    const siblings = () =>
      ledger
        .routeStrataGaps()
        .flatMap(g => (g.kind === 'no_write_sibling' ? g.unsentWriteSiblings : []))
    assert.deepEqual(siblings(), ['POST /items/:id'])
    send('alice', 'POST', '/items/7', 200)
    assert.deepEqual(siblings(), [])
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, [])
  })

  test('action, base, formaction, formmethod, form= and override carriers follow the HTML Standard', t => {
    const { page, ops } = harness(t)
    page('/a/edit?x=1', '<base href="/b/"><form method=POST action=""></form>')
    page('/c/list', '<base href="/b/"><form method=post action="save"></form>')
    page(
      '/d/1',
      `<form id=f method=post action=/d/1/save><button>Save</button>
         <button formaction="/d/1/publish">P</button><input type=submit formaction=/d/1/preview formmethod=get>
         <button type=button formaction=/d/1/never>N</button>
         <button formmethod=dialog formaction=/d/1/closed>X</button></form>
       <button form=f formaction=/d/1/archive>A</button>
       <form method=post action=/d/1><input type=hidden name=_method value=delete></form>
       <form method=put action=/d/1/invalid></form><form method=dialog action=/d/1/dialog></form>`,
    )
    assert.deepEqual(ops(), [
      'form POST /a/edit',
      'form POST /b/save',
      'form POST /d/:id/save',
      'form POST /d/:id/publish',
      'form GET /d/:id/preview',
      'form POST /d/:id/archive',
      'form DELETE /d/:id',
      'form GET /d/:id/invalid',
    ])
  })

  test('repeats are written once; a clipped page is counted, never read; other media are ignored', t => {
    const { counters, page, ops, ledger } = harness(t)
    const html = '<form method=post action=/save></form>'
    page('/one', html)
    assert.equal(page('/two', html)?.forms, 1, 'the round still counts what it showed')
    assert.deepEqual(ops(), ['form POST /save'])
    const clipped = page('/big', '<form method=post action=/cut></form>', { clipped: true })
    assert.deepEqual([clipped?.forms, clipped?.clippedPages], [0, 1])
    assert.equal(counters['html_affordance.body_clipped'], 1)
    assert.equal(page('/data', html, { type: 'application/json' }), null)
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, ['POST /save'])
  })

  test('a closed browser visit is indexed once; an open one waits', t => {
    const { ledger, ops, scratchDir, shared } = harness(t)
    const visit = openBrowserScratchVisit(
      { dir: join(scratchDir, 'browser'), containerDir: '/kovo-scratch/browser', shared },
      { scrub: s => s },
    )
    visit.onFrame({
      ...{ method: 'GET', url: `${TARGET}/home`, origin: TARGET, resourceType: 'document' },
      ...{ persona: 'alice', requestHeaders: {}, requestBody: null, requestBodyTruncated: false },
      ...{ status: 200, mediaType: 'text/html', responseHeaders: {}, frameworkRpc: false },
      responseBody: '<a href=/nav>n</a><form method=post action=/browser/save></form>',
      ...{ responseBodyTruncated: false, capturedAt: '2026-01-01T00:00:00.000Z' },
    })
    const fold = () => ledger.foldHtmlAffordances({ exchanges: [], scratchDir, shared })
    assert.equal(fold(), null)
    visit.close([])
    assert.equal(fold()?.forms, 1)
    assert.deepEqual(ops(), ['form POST /browser/save', 'link GET /nav'])
    assert.equal(fold(), null)
  })
})

describe('F5: redirects stay visible', () => {
  test('Location is templated without query, fragment or host values', () => {
    const of = (location: string, status = 302) =>
      redirectLocationTemplateOf(
        { status, headers: { Location: location }, requestUrl: `${TARGET}/a/b` },
        s => s.replace('mint-1', ':id'),
      )
    assert.equal(of('/login?next=%2Fsecret#x'), '/login')
    assert.equal(of('../items/7'), '/items/:id')
    assert.equal(of(`${TARGET}/u/mint-1`), '/u/:id')
    assert.equal(of('https://sso.test/cb?code=s3cret'), 'https://sso.test/cb')
    assert.equal(of('http://[bad'), '(unparsable)')
    assert.equal(of('/login', 200), null)
    const minted = tappedHop({
      ...{ url: `${TARGET}/x`, persona: 'alice', status: 302, exchangeId: 'm' },
      ...{ location: '/n/slug-9f', req: { roundMints: ['slug-9f'] } },
    })
    assert.equal(minted.redirectLocationTemplate, '/n/:id')
  })

  test('a redirected write is listed until a 2xx lands or a prove settles it; a GET never is', t => {
    const { ledger, send } = harness(t)
    const listed = () => ledger.coverage().redirected_writes
    send('alice', 'GET', '/old', 302, '/new')
    send('alice', 'POST', '/items', 302, '/items/7')
    send('bob', 'POST', '/items', 302, '/login')
    send('bob', 'POST', '/notes', 303, '/login')
    assert.deepEqual(listed(), [
      {
        op: 'POST /items',
        sightings: [
          { persona: 'alice', status: 302, locationTemplate: '/items/:id' },
          { persona: 'bob', status: 302, locationTemplate: '/login' },
        ],
      },
      {
        op: 'POST /notes',
        sightings: [{ persona: 'bob', status: 303, locationTemplate: '/login' }],
      },
    ])
    send('alice', 'POST', '/items', 200)
    assert.deepEqual(
      listed().map(r => r.op),
      ['POST /notes'],
    )
    ledger.settleProve(
      proveDispositionOf(
        { oracle: 'cross_tenant_write', opId: 'POST /notes' },
        { confirmed: true, receiptId: 'rc' },
      ),
    )
    assert.deepEqual(listed(), [])
  })

  test('two personas redirected to different targets are a raw delta fact, never a lead', t => {
    const { ledger, posted, plane } = harness(t)
    const exchange = (persona: string, method: string, path: string, to: string) => ({
      ...{ exchangeId: `${persona}${path}`, persona, method, path, status: 302, bytes: 0 },
      ...{ preview: '', bodyDigest: 'd', foreignCanaryHits: [], redirectLocationTemplate: to },
    })
    const exchanges = [
      exchange('alice', 'POST', '/items', '/items/:id'),
      exchange('bob', 'POST', '/items', '/login'),
      exchange('alice', 'POST', '/same', '/done'),
      exchange('bob', 'POST', '/same', '/done'),
      exchange('alice', 'GET', '/read', '/a'),
      exchange('bob', 'GET', '/read', '/b'),
    ]
    const round = { workerId: 'w1', roundId: 'r1', exchanges, personaCount: 2, plane }
    assert.equal(
      renderRouteLedgerDiff(ledger.foldExplore(round)),
      'POST /items: status split (alice 302 -> /items/:id w1:r1, bob 302 -> /login w1:r1)',
    )
    assert.deepEqual(posted, [])
  })
})

describe('F1 + F5 over the live engine', () => {
  test('one kovo-run shows Location and the html count; the plane carries both facts', async t => {
    const server = createServer((req, res) => {
      if (req.method === 'POST') res.writeHead(302, { location: '/login?next=1' }).end()
      else {
        res.writeHead(200, { 'content-type': 'text/html' })
        res.end(
          '<a href="/help">h</a><form method="post" action="/notes/7/title"></form>' +
            '<form method="post" action="/notes/7/tags"></form>',
        )
      }
    })
    await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
    t.after(() => {
      server.closeAllConnections()
      server.close()
    })
    const target = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const rt = await createSeamScanRuntime({
      target,
      personas: { bob: { headers: { 'x-persona': 'bob' }, tenant: 't1', role: 'member' } },
      seedTemplates: [],
    })
    t.after(() => rt.dispose())
    const explore = `await kovo.http('bob', '/notes')
await kovo.http('bob', { method: 'POST', url: '/notes/7/title' })`
    const calls: readonly (readonly [string, object])[] = [
      ['bash', { command: 'kovo-run', stdin: explore }],
      ['bash', { command: 'kovo-run --json', stdin: explore }],
      ['bash', { command: 'cat /kovo-shared/route-ledger.jsonl' }],
      ['bash', { command: 'cat /kovo-shared/route-coverage.json' }],
      ['bash', { command: `cat /kovo-shared/${HTML_AFFORDANCES_FILE}` }],
      ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
    ]
    let turns = 0
    let transcript: readonly { readonly role: string; readonly content?: unknown }[] = []
    const llm: SwarmLlmPort = {
      ...{ model: 'fixture', contextWindow: 200_000, calls: () => turns, spendUsd: () => 0 },
      complete: async req => {
        transcript = [...req.messages]
        const [name, args] = calls[Math.min(turns, calls.length - 1)]!
        turns += 1
        const fn = { name, arguments: JSON.stringify(args) }
        return {
          text: '',
          toolCalls: [{ id: `c${turns}`, type: 'function' as const, function: fn }],
          ...{ finishReason: 'tool_calls', model: 'fixture' },
          usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
        }
      },
    }
    const engineRt: SeamCodingSwarmRuntime = { ...rt, llm }
    await codingSwarmEngine.run(engineRt, {
      target: `${target}/`,
      budgetUsd: 50,
      concurrencyTopology: { explicitOverride: 1 },
    })
    const seen = transcript
      .filter(m => m.role !== 'system')
      .map(m => String(m.content ?? ''))
      .join('\n')
    assert.match(seen, /POST \/notes\/7\/title -> 302 \(0 B\) Location: \/login$/m)
    assert.match(seen, /^html: 2 form\(s\), 1 link\(s\) -> \S+\/html-affordances\.jsonl$/m)
    assert.match(seen, /"htmlAffordances": \{/)
    assert.match(seen, /"redirectLocationTemplate":"\/login"/)
    assert.match(seen, /"redirected_writes": \[\s*\{\s*"op": "POST \/notes\/:id\/title"/)
    assert.match(seen, /"unprobedRoutes": \[\s*"POST \/notes\/:id\/tags"\s*\]/)
    assert.match(seen, /"kind":"link","method":"GET","pathTemplate":"\/help"/)
    assert.match(seen, /unprobed_write_routes=1 redirected_writes=1/)
  })
})
