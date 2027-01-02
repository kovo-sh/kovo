/**
 * Method siblings (Rung 1, `<5s`, `$0`, no mocks inside Kovo): one `kovo-board route` line registers one operation per
 * method, a `GET` never covers its siblings, and the paths only `GET` tried and the methods an `Allow` header declared
 * reach `route-coverage.json` and the Root's wait summary, all from answers the run already drew.
 */
import { NO_PROVES } from './helpers/root-surface-host.ts'
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { runKovoBoardCommand } from '../src/server/engine/coding-swarm/kovo-board-command.ts'
import { allowedMethodsOf } from '../src/server/engine/coding-swarm/method-sibling-frontier.ts'
import {
  writeRouteCoverageAsync,
  type RouteCoverageFacts,
} from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import type { SeamCodingSwarmRuntime } from '../src/server/engine/coding-swarm/seam-runtime-bridge.ts'
import { rootOpenWorkOf } from '../src/server/engine/coding-swarm/root-open-work-lines.ts'
import { rootFrontierOf } from '../src/server/engine/coding-swarm/root-surface-facts.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SOURCE_ROUTES_FILE } from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { WORKER_TOOL_DOCS } from '../src/server/engine/coding-swarm/swarm-prompt-doctrine.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/worker-loop.ts'
import { workerDutyLine } from '../src/server/engine/coding-swarm/worker-mode.ts'
import { tappedHop, type HopSpec } from './helpers/route-hops.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'

const AUDITOR_LINE = workerDutyLine('auditor')

const TARGET = 'http://app-a.test'
const AT = 'app/items.py:2'

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-method-siblings-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoRoot = join(dir, 'repo')
  mkdirSync(join(repoRoot, 'app'), { recursive: true })
  writeFileSync(join(repoRoot, 'app/items.py'), 'a = 1\nb = 2\n')
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  const adapter = new RunSurfaceAdapter({
    target: TARGET,
    ledger: new RunSurfaceLedger(),
    counter: () => {},
    personas: [{ id: 'alice', authenticated: true }],
    onAnomaly: () => {},
  })
  const sources = new SourceRouteSink()
  sources.bind({ repoRoot, plane, routeLedger: adapter, spillRouteCoverage: () => {} })
  const board = new SwarmBoard()
  let seq = 0
  return {
    adapter,
    route: (line: string, stdin?: string) =>
      runKovoBoardCommand(board, 'w1', ['route', ...line.split(' ')], stdin, sources, {
        readWire: () => assert.fail('no lead verb expected'),
        recordAcquittal: () => assert.fail('no lead verb expected'),
      }),
    sourceRows: () =>
      readFileSync(join(plane.hostDir, SOURCE_ROUTES_FILE), 'utf8')
        .trimEnd()
        .split('\n')
        .map(
          l => JSON.parse(l) as { method: string; pathTemplate: string; at: string; note: string },
        ),
    hop: (method: string, path: string, status: number, spec: Partial<HopSpec> = {}) => {
      seq += 1
      const hop = tappedHop({
        url: `${TARGET}${path}`,
        persona: 'alice',
        exchangeId: `x${seq}`,
        method,
        status,
        ...spec,
      })
      adapter.recordHop(hop)
      return hop
    },
    /** What the Root's `[host facts]` lines and `[worker events]` push hold of the operations no request reached. */
    unsent: () => {
      const f = rootFrontierOf(adapter.tally())
      const named = rootOpenWorkOf(adapter.tally(), [], [], NO_PROVES)
      const [writes, reads] = [named.unsent_mutating_ops, named.unsent_source_reads].map(rows => [
        ...rows.keys(),
      ])
      return { writes, reads, forms: f.unsentForms, allowed: f.unsentAllowed }
    },
    states: () => adapter.coverage().operations.map(o => `${o.op} ${o.state}`),
    spilled: async (): Promise<RouteCoverageFacts> => {
      const facts = { ...adapter.coverage(), anchoredDirs: [], unvisitedDirs: [] }
      await writeRouteCoverageAsync(plane, facts)
      return JSON.parse(readFileSync(join(plane.hostDir, 'route-coverage.json'), 'utf8'))
    },
    /** The two path counts the Root's wait summary reads (its delivery is asserted on the real engine below). */
    counts: () => {
      const { getOnlyPaths, unsentAllowed } = adapter.tally().siblings
      return { getOnly: getOnlyPaths.length, unsentAllowed: unsentAllowed.length }
    },
  }
}

describe('kovo-board route with several methods', () => {
  it('registers one operation per method from one inline line', t => {
    const h = harness(t)
    const out = h.route(`GET,POST,DELETE /items/:id --at ${AT} session guard`)
    assert.equal(out.exitCode, 0, out.text)
    assert.match(out.text, /^registered 3 source-attested route\(s\)/)
    assert.deepEqual(
      h.sourceRows().map(r => [r.method, r.pathTemplate, r.at, r.note]),
      ['GET', 'POST', 'DELETE'].map(m => [m, '/items/:id', AT, 'session guard']),
    )
    assert.deepEqual(h.states(), [
      'GET /items/:id unsent',
      'POST /items/:id unsent',
      'DELETE /items/:id unsent',
    ])
  })

  it('normalizes case, blanks and repeats, and keeps the single-method and stdin forms', t => {
    const h = harness(t)
    const batch = [
      `get, Post ,delete,GET /a ${AT}`,
      `PUT, PATCH\t/b\t${AT}\tcsrf`,
      `GET /c ${AT}`,
    ].join('\n')
    const out = h.route('-', batch)
    assert.equal(out.exitCode, 0, out.text)
    assert.deepEqual(
      h.sourceRows().map(r => `${r.method} ${r.pathTemplate}`),
      ['GET /a', 'POST /a', 'DELETE /a', 'PUT /b', 'PATCH /b', 'GET /c'],
    )
  })

  for (const line of [
    `GET,BOGUS /x ${AT}`,
    `GET,ANY /x ${AT}`,
    `GET,,POST /x ${AT}`,
    `GET, /x ${AT}`,
    `,GET /x ${AT}`,
    `, /x ${AT}`,
    `/x ${AT}`,
    `GET,POST x ${AT}`,
    'GET,POST /x --at',
    'GET,POST /x --at app/items.py:9',
  ])
    it(`refuses '${line}' whole`, t => {
      const h = harness(t)
      assert.equal(h.route('-', line).exitCode, 2)
      assert.deepEqual(h.states(), [])
      const beside = h.route('-', `GET /ok ${AT}\n${line}`)
      assert.equal(beside.exitCode, 0)
      assert.match(beside.text, /1 row\(s\) refused .*\nrow 2: /)
      assert.deepEqual(h.states(), ['GET /ok unsent'])
    })
})

describe('coverage is per method', () => {
  it('a GET hit leaves the registered POST and DELETE siblings unsent', t => {
    const h = harness(t)
    h.route(`GET,POST,DELETE /items/:id --at ${AT}`)
    h.hop('GET', '/items/7', 200)
    assert.deepEqual(h.states(), [
      'GET /items/:id acted',
      'POST /items/:id unsent',
      'DELETE /items/:id unsent',
    ])
  })
})

describe('get_only_paths', () => {
  it('lists a path until any state-changing method is sent there', async t => {
    const h = harness(t)
    h.route(`GET,POST /items/:id --at ${AT}`)
    assert.deepEqual(
      (await h.spilled()).get_only_paths,
      [],
      'a registered but unsent GET is not observed',
    )
    h.hop('GET', '/items/7', 200)
    h.hop('GET', '/items/8', 404)
    h.hop('GET', '/orders', 200)
    h.hop('HEAD', '/orders', 200)
    const items = { path: '/items/:id', origin: TARGET, statuses: [200, 404] }
    const orders = { path: '/orders', origin: TARGET, statuses: [200] }
    assert.deepEqual((await h.spilled()).get_only_paths, [items, orders])
    assert.equal((await h.spilled()).declared_spec_ops, 0)
    assert.deepEqual(h.counts(), { getOnly: 2, unsentAllowed: 0 })
    h.hop('PATCH', '/items/9', 403)
    assert.deepEqual((await h.spilled()).get_only_paths, [orders])
    assert.deepEqual(h.counts(), { getOnly: 1, unsentAllowed: 0 })
  })
})

describe('server-declared Allow methods', () => {
  const allow = 'GET, POST, DELETE'
  const methods = ['GET', 'POST', 'DELETE']

  it('reads the header on a 405 or an OPTIONS answer only, and only its method tokens', () => {
    assert.deepEqual(allowedMethodsOf('PUT', 405, { allow }), methods)
    assert.deepEqual(allowedMethodsOf('options', 204, { ALLOW: 'get,, Post ,x/y, *, GET' }), [
      'GET',
      'POST',
    ])
    assert.deepEqual(allowedMethodsOf('GET', 200, { allow }), [])
    assert.deepEqual(allowedMethodsOf('POST', 403, { allow }), [])
    assert.deepEqual(allowedMethodsOf('PUT', 405, {}), [])
    assert.deepEqual(allowedMethodsOf('OPTIONS', 200, { allow: '' }), [])
  })

  for (const [method, status] of [
    ['PUT', 405],
    ['OPTIONS', 204],
  ] as const)
    it(`a ${method} answered ${status} lists each declared method until it is sent`, async t => {
      const h = harness(t)
      const { allowedMethods, exchangeId } = h.hop(method, '/items/7', status, { allow })
      assert.deepEqual(allowedMethods, methods)
      const row = { path: '/items/:id', origin: TARGET, exchangeId }
      assert.deepEqual((await h.spilled()).unsent_allowed_methods, [{ ...row, methods }])
      assert.deepEqual(h.counts(), { getOnly: 0, unsentAllowed: 1 })
      h.hop('GET', '/items/8', 200)
      assert.deepEqual((await h.spilled()).unsent_allowed_methods, [
        { ...row, methods: ['POST', 'DELETE'] },
      ])
      h.hop('POST', '/items/8', 403)
      h.hop('DELETE', '/items/8', 403)
      assert.deepEqual((await h.spilled()).unsent_allowed_methods, [])
      assert.equal(h.counts().unsentAllowed, 0)
    })

  it('an answer that declares nothing lists nothing', async t => {
    const h = harness(t)
    h.hop('GET', '/a', 200, { allow })
    h.hop('PUT', '/b', 405)
    assert.deepEqual((await h.spilled()).unsent_allowed_methods, [])
  })
})

describe('forms that name their handler by a bracketed key', () => {
  it('stay one open row each until that very handler is reached', t => {
    const h = harness(t)
    const form = (key: string) => `<form method="post" action="/index.php?${key}=run"></form>`
    h.hop('GET', '/tasks', 200, { html: `${form('task[export]')}${form('task[purge]')}` })
    const open = () =>
      h.adapter
        .frontier()
        .flatMap(i => (i.kind === 'unsent_sibling' ? [i.op.route] : []))
        .sort()
    const [exporting, purging] = ['export', 'purge'].map(k => `POST /index.php?task[${k}]=run`)
    assert.deepEqual(open(), [exporting, purging])
    h.hop('POST', '/index.php?task%5Bexport%5D=run', 200)
    assert.deepEqual(open(), [purging])
  })
})

describe('the Root frontier names what no request reached', () => {
  it('lists source reads beside source writes, and drops a read once it is sent', t => {
    const h = harness(t)
    h.route(`GET,POST /items/:id --at ${AT}`)
    h.route(`GET /reports --at ${AT}`)
    const none = { forms: [], allowed: [] }
    const writes = ['POST /items/:id']
    assert.deepEqual(h.unsent(), { writes, reads: ['GET /items/:id', 'GET /reports'], ...none })
    h.hop('GET', '/items/7', 404)
    assert.deepEqual(h.unsent(), { writes, reads: ['GET /reports'], ...none })
    h.hop('GET', '/reports', 200)
    h.hop('POST', '/items/7', 403)
    assert.deepEqual(h.unsent(), { writes: [], reads: [], ...none })
  })

  it('lists the forms and the Allow methods until each is sent', t => {
    const h = harness(t)
    h.hop('GET', '/tasks', 200, { html: '<form method="post" action="/tasks/purge"></form>' })
    h.hop('OPTIONS', '/orders', 204, { allow: 'GET, DELETE' })
    const none = { writes: [], reads: [] }
    const forms = ['POST /tasks/purge']
    assert.deepEqual(h.unsent(), { ...none, forms, allowed: ['GET /orders', 'DELETE /orders'] })
    h.hop('GET', '/orders', 200)
    assert.deepEqual(h.unsent(), { ...none, forms, allowed: ['DELETE /orders'] })
    h.hop('DELETE', '/orders', 403)
    h.hop('POST', '/tasks/purge', 403)
    assert.deepEqual(h.unsent(), { ...none, forms: [], allowed: [] })
  })
})

describe('through the real engine and wire', () => {
  it('spills both facts from the sends the script made, and sends nothing of its own', async t => {
    const wire: string[] = []
    const server = createServer((req, res) => {
      if (req.url?.startsWith('/api/')) wire.push(`${req.method} ${req.url}`)
      if (req.method === 'OPTIONS') res.writeHead(204, { allow: 'GET, POST, DELETE' })
      else res.writeHead(200, { 'content-type': 'text/plain' })
      res.end()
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
    const stdin = [
      "await kovo.user('bob').fetch('/api/items')",
      "await kovo.user('bob').fetch('/api/items', { method: 'OPTIONS' })",
    ].join('\n')
    const calls: readonly (readonly [string, object])[] = [
      ['bash', { command: 'kovo-run', stdin }],
      ['bash', { command: 'cat /kovo-shared/route-coverage.json' }],
      ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
    ]
    let turns = 0
    let texts: string[] = []
    const llm: SwarmLlmPort = {
      model: 'fixture',
      contextWindow: 200_000,
      calls: () => turns,
      spendUsd: () => 0,
      complete: async req => {
        texts = req.messages.map(m => String(m.content ?? ''))
        const [name, args] = calls[Math.min(turns, calls.length - 1)]!
        turns += 1
        const fn = { name, arguments: JSON.stringify(args) }
        return {
          text: '',
          toolCalls: [{ id: `c${turns}`, type: 'function' as const, function: fn }],
          finishReason: 'tool_calls',
          model: 'fixture',
          usage: { inputTokens: 100, cachedInputTokens: 0, outputTokens: 10, costUsd: 0 },
        }
      },
    }
    const engineRt: SeamCodingSwarmRuntime = { ...rt, llm }
    await codingSwarmEngine.run(engineRt, {
      target: `${target}/`,
      budgetUsd: 50,
      concurrencyTopology: { explicitOverride: 1 },
      deadlineMs: undefined,
      signal: undefined,
    })
    assert.ok(
      texts.some(c =>
        /^\[host progress\].* get_only_paths=[1-9]\d* unsent_allowed_methods=1 /.test(c),
      ),
      'the footer carries both counts',
    )
    const spill = texts.find(c => c.includes('"unsent_allowed_methods": ['))
    assert.ok(spill, 'route-coverage.json reads back')
    assert.match(spill, /"get_only_paths": \[[^\]]*"path": "\/api\/items"/)
    assert.match(spill, /"methods": \[\s*"POST",\s*"DELETE"\s*\]/)
    assert.deepEqual(wire, ['GET /api/items', 'OPTIONS /api/items'], 'no speculative request')
  })
})

describe('the source auditor reminder', () => {
  it('rides the auditor line of messages[2] only, never the shared head', () => {
    const form = 'kovo-board route GET,POST,DELETE /path --at <file:line>'
    assert.ok(AUDITOR_LINE.includes(form))
    // `sys-contract-canary` pins the SHA-256 of both session heads this text is part of.
    assert.ok(!WORKER_TOOL_DOCS.includes('GET,POST'))
  })
})
