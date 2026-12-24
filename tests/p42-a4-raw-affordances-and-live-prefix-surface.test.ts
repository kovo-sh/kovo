/**
 * P42 A4 (Rung 1, hermetic, `$0`, < 5s): the live frontier the Root reads, over the REAL ledger, hop tap and engine.
 *   (a) links and forms of received pages no round sent are named on the idle surface, one row per operation, and links
 *       never enter `unprobedRoutes`;
 *   (b) unprobed operations under the observed live prefix rank ahead of unprefixed `404`-only ones and carry a concrete
 *       live path holding their ids;
 *   (c) one engine run delivers both through `wait_for_workers`.
 * The KV prefix is pinned by `swarm-prompt-kv-prefix.test.ts`; none of these facts is rendered into a prompt.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'

import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { unprobedWriteRoutesOf } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  rootIdleSurfaceOf,
  UnprobedWriteRouteDeltas,
} from '../src/server/engine/coding-swarm/root-idle-surface.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { SwarmRouteLedger } from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import type { ProveExploreExchange } from '../src/server/verify/coding-prove/prove-explore.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const TARGET = 'http://app-a.test'

function harness(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'p42-a4-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const scratchDir = join(root, 'scratch')
  mkdirSync(join(scratchDir, 'exchanges'), { recursive: true })
  const shared = { dir: join(root, 'shared'), containerDir: '/kovo-shared' }
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter: () => {},
    personas: [{ id: 'alice', authenticated: true, tenant: 't1', role: 'member' }],
    onAnomaly: () => {},
  })
  let seq = 0
  const page = (path: string, html: string) => {
    const stem = `r${(seq += 1)}-e1`
    writeFileSync(join(scratchDir, 'exchanges', `${stem}.body`), html)
    const exchange: ProveExploreExchange = {
      ...{ exchangeId: stem, persona: 'alice', method: 'GET', path, status: 200 },
      ...{ bytes: html.length, preview: '', bodyDigest: stem, foreignCanaryHits: [] },
      archive: {
        artifact: `/kovo-scratch/exchanges/${stem}.body`,
        meta: `/kovo-scratch/exchanges/${stem}.meta.json`,
        contentType: 'text/html',
        bodyBytes: html.length,
        bodyDigest: stem,
        bodyTruncated: false,
      },
    }
    ledger.foldHtmlAffordances({ exchanges: [exchange], scratchDir, shared })
  }
  const send = (method: string, path: string, status: number) =>
    ledger.recordHop(
      tappedHop({
        ...{ url: `${TARGET}${path}`, persona: 'alice', method, status },
        exchangeId: `x${(seq += 1)}`,
      }),
    )
  const deltas = new UnprobedWriteRouteDeltas()
  const facts = () => ({ ...ledger.coverage(), untouchedDirs: [], thrashRoutes: [] })
  const idle = () => {
    const s = rootIdleSurfaceOf({
      ...{ maxChildren: 2, activeChildren: 0, remainingWallSec: null, routeCoverageFile: null },
      ...{ tier0Open: () => [], unprobedRouteFamilies: () => [], repeatedRejectClasses: [] },
      ...{ routes: facts(), writeRouteDeltas: deltas, provesRun: { authz: 0, nonAuthz: 0 } },
    })
    assert.ok(s?.slots === 'idle')
    return s
  }
  return { ledger, page, send, idle, facts, deltas }
}

describe('(a) unsent HTML affordances', () => {
  const HTML = `<a href="/items?page=2">2</a><a href="/items?page=3&sort=asc">3</a><a href="/items/7/export">e</a>
    <a href="/items/8/export">e</a><form action="/search"><input name=q></form>
    <form method=post action="/items/7/share"><input name=to></form><a href="https://other.test/x">o</a>`

  test('are named once per operation, never as an unprobed GET route', t => {
    const { ledger, page, idle } = harness(t)
    page('/home', HTML)
    assert.deepEqual(idle().unsentHtmlAffordances, {
      total: 4,
      added: [
        { op: 'GET /search', via: 'form', url: `${TARGET}/search`, queryNames: [] },
        {
          op: 'POST /items/:id/share',
          via: 'form',
          url: `${TARGET}/items/7/share`,
          queryNames: [],
        },
        { op: 'GET /items', via: 'link', url: `${TARGET}/items`, queryNames: ['page', 'sort'] },
        {
          op: 'GET /items/:id/export',
          via: 'link',
          url: `${TARGET}/items/7/export`,
          queryNames: [],
        },
      ],
    })
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, ['POST /items/:id/share'])
  })

  test('a send retires a row, a later result names only new rows, a fresh conversation all of them', t => {
    const { page, send, idle, deltas } = harness(t)
    page('/home', HTML)
    idle()
    send('GET', '/items/9/export', 200)
    page('/more', '<a href="/reports">r</a>')
    const { total, added } = idle().unsentHtmlAffordances
    assert.deepEqual([total, added.map(r => r.op)], [4, ['GET /reports']])
    deltas.reset()
    assert.equal(idle().unsentHtmlAffordances.added.length, 4)
  })
})

describe('(b) unprobed operations under the observed live prefix', () => {
  const declared = [
    ['DELETE', '/legacy/users/{id}'],
    ['GET', '/other/{id}'],
    ['GET', '/ctx/api/items/{id}/notes/{noteId}'],
    ['DELETE', '/ctx/api/teams/{id}'],
    ['GET', '/ctx/api/status'],
  ] as const
  const seeded = (t: TestContext) => {
    const h = harness(t)
    h.ledger.seedDeclaredRoutes(
      declared.map(([method, pathTemplate]) => ({ method, pathTemplate })),
    )
    h.send('DELETE', '/legacy/users/4', 404)
    return h
  }

  test('rank ahead of unprefixed 404-only routes and carry a live exemplar', t => {
    const { ledger, send, idle, facts } = seeded(t)
    const names = declared.map(([m, p]) => `${m} ${p}`)
    assert.deepEqual(ledger.probeCoverage().unprobedRoutes, names, 'no live prefix: ledger order')
    for (const path of ['/ctx/api/items', '/ctx/api/items/7', '/ctx/api/users'])
      send('GET', path, 200)
    const cov = ledger.probeCoverage()
    assert.deepEqual(cov.observedLivePrefixes, ['/ctx/api'])
    assert.deepEqual(
      cov.unprefixedNotFoundOnly.map(r => r.op),
      ['DELETE /legacy/users/:id'],
    )
    assert.deepEqual(cov.unprobedRoutes, [names[2], names[3], names[4], names[1], names[0]])
    assert.deepEqual(unprobedWriteRoutesOf(facts()), [names[3], names[0]])
    const s = idle()
    assert.deepEqual(s.observedLivePrefixes, ['/ctx/api'])
    assert.deepEqual(s.unprobedLivePrefixOps, {
      total: 1,
      added: [{ op: names[2], liveExemplar: '/ctx/api/items/7' }],
    })
  })

  test('an id no live path carried is never invented', t => {
    const { send, idle } = seeded(t)
    for (const path of ['/ctx/api/items', '/ctx/api/orders', '/ctx/api/users'])
      send('GET', path, 200)
    send('GET', '/ctx/api/items/7', 403)
    assert.deepEqual(idle().unprobedLivePrefixOps, { total: 0, added: [] })
  })
})

test('(c) one engine run delivers both facts through wait_for_workers', async t => {
  const server = createServer((_req, res) => {
    res.writeHead(200, { 'content-type': 'text/html' })
    res.end(
      '<a href="/help?page=2">h</a><form method="post" action="/ctx/api/items/7/share"></form>',
    )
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
  const stdin = ['/ctx/api/items', '/ctx/api/items/7', '/ctx/api/users']
    .map(path => `await kovo.http('bob', '${path}')`)
    .join('\n')
  const calls: readonly (readonly [string, object])[] = [
    ['bash', { command: 'kovo-run', stdin }],
    ['wait_for_workers', { waitSec: 1 }],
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
  const waited = transcript.map(m => String(m.content ?? '')).find(c => c.includes('"idleSurface"'))
  assert.ok(waited, 'wait_for_workers answered')
  assert.match(waited, /"observedLivePrefixes": \[\s*"\/ctx\/api"\s*\]/)
  assert.match(
    waited,
    /"op": "POST \/ctx\/api\/items\/:id\/share",\s*"liveExemplar": "\/ctx\/api\/items\/7"/,
  )
  assert.match(waited, /"op": "GET \/help",\s*"via": "link"/)
})
