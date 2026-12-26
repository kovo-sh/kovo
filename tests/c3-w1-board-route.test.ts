/**
 * C3 W1 `kovo-board route` / `lead --at` / `fact --prelude` (Rung 1, no mocks inside Kovo):
 *   - an anchor naming a missing file, a line past its end or a path outside the checkout exits 2 and writes nothing;
 *   - a batch lands in `source-routes.jsonl` and the route ledger only: the board and `board_messages` stay empty;
 *   - `lead --at` verifies the anchor and persists one anchored lead (no unserved line cache is promised);
 *   - a wire-fact lead on a registered route reaches only the workers on that code;
 *   - `fact --prelude` posts the fact and freezes it into the app prelude once;
 *   - the production engine binds the sink: a scripted Root registers routes end to end.
 */
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import type { RuntimeSourceLead } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  APP_PRELUDE_FILE,
  renderSharedPlaneReadme,
  SOURCE_ROUTES_FILE,
} from '../src/server/engine/coding-swarm/shared-plane-readme.ts'
import {
  postWireFactLead,
  SourceLeadEmitter,
} from '../src/server/engine/coding-swarm/source-leads.ts'
import { SourceRouteSink } from '../src/server/engine/coding-swarm/source-route-sink.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { bindSwarmLeadPersistence } from '../src/server/engine/live-adapters.ts'
import { Store } from '../src/server/store.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { tappedHop } from './helpers/route-hops.ts'
import { factBoundBoard } from './helpers/swarm-board-test-factory.ts'
import { discoveredOps } from './helpers/route-coverage.ts'
import { hostOnlyPlaneOf } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { toCanonicalOrigin } from '../src/server/core/ports/floor-and-load.ts'
import { operationKey } from './helpers/branded-seams.ts'

const TARGET = 'http://app-a.test'
const VIEW = 'app/views/preview.py'
const viewLine = (n: number): string => `line_${n} = render(${n})`
const BATCH = [
  `POST\t/templates/preview\t${VIEW}:44\tauth`,
  'DELETE /orders/{slug} /repos/app/orders.py:2 csrf + session',
  '',
].join('\n')

function tempDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-board-route-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A 60-line view and a 3-line controller, each ending in a newline. */
function checkout(dir: string): string {
  const root = join(dir, 'repo')
  mkdirSync(join(root, 'app/views'), { recursive: true })
  const view = Array.from({ length: 60 }, (_, i) => viewLine(i + 1))
  writeFileSync(join(root, VIEW), `${view.join('\n')}\n`)
  writeFileSync(join(root, 'app/orders.py'), 'a = 1\nb = 2\nc = 3\n')
  return root
}

function harness(t: TestContext, mode: 'whitebox' | 'blackbox' = 'whitebox') {
  const dir = tempDir(t)
  const store = new Store(dir)
  t.after(() => store.close())
  const { id: projectId } = store.createProject({
    requestId: randomUUID(),
    name: 'Board routes',
    seeds: ['https://board-route.example'],
    environment: 'public',
  })
  const { id: runId } = store.createRun({
    requestId: randomUUID(),
    projectId,
    goal: 'Register source routes.',
    sourceMode: 'public',
    capabilityTier: 2,
    budgetUsd: 5,
    budgetRequests: 200,
    maxRpsPerOrigin: 30,
    workerConcurrency: 2,
    workerMaxTurns: 20,
  })
  const repoRoot = mode === 'whitebox' ? checkout(dir) : null
  const hostDir = join(dir, 'shared')
  const counters = new Map<string, number>()
  const routeLedger = new RunSurfaceAdapter({
    ledger: new RunSurfaceLedger(),
    target: TARGET,
    counter: (name, delta = 1) => void counters.set(name, (counters.get(name) ?? 0) + delta),
    personas: [],
    onAnomaly: () => {},
  })
  const sourceRoutes = new SourceRouteSink()
  sourceRoutes.bind({
    repoRoot,
    plane: { hostDir, mountedAt: '/kovo-shared' },
    routeLedger,
    spillRouteCoverage: () => {},
  })
  const { board, mirrored } = factBoundBoard()
  const postSourceLead = bindSwarmLeadPersistence(store, store.run(runId), [])
  const rt = { kernel: { postSourceLead } } as unknown as MinimalSwarmRuntime
  const emitter = new SourceLeadEmitter({
    rt,
    board,
    workerId: 'w1',
    area: 'app',
    role: { kind: 'subworker', brief: 'read handlers' },
    plane: hostOnlyPlaneOf(tmpdir()),
    ledger: { sourceRoutes },
  })
  return {
    rt,
    board,
    mirrored,
    counters,
    routeLedger,
    sourceRoutes,
    hostDir,
    run: (argv: readonly string[], stdin?: string) => emitter.runBoardCommand(argv, stdin),
    boardMessages: () => store.listBoardMessages(runId, {}).map(m => m.body),
    routesFile: join(hostDir, SOURCE_ROUTES_FILE),
  }
}

const unverifiable: readonly (readonly [string, RegExp])[] = [
  ['app/missing.py:1', /PATH_NOT_FOUND/],
  [`${VIEW}:61`, /line out of range \(app\/views\/preview\.py has 60 lines\)/],
  [`${VIEW}:0`, /is not file:line/],
  [VIEW, /is not file:line/],
  ['../outside.py:1', /PATH_TRAVERSAL/],
  ['/etc/hostname:1', /PATH_OUTSIDE_REPO/],
  ['app/views:1', /NOT_A_FILE/],
]

describe('file:line anchors fail closed', () => {
  for (const [at, reason] of unverifiable) {
    it(`${at} exits 2 and writes nothing`, t => {
      const h = harness(t)
      const route = h.run(['route', '-'], `${BATCH}GET\t/ok\t${at}\n`)
      assert.equal(route.exitCode, 2)
      assert.match(route.text, reason)
      assert.match(route.text, /row 3: /, 'the refused row is named')
      const lead = h.run(['lead', 'app', '--at', at, '--route', 'GET /ok', 'flaw'])
      assert.equal(lead.exitCode, 2)
      assert.match(lead.text, reason)
      assert.equal(existsSync(h.routesFile), false, 'the valid rows of the batch are not written')
      assert.equal(h.routeLedger.tally().discovered, 0)
      assert.equal(h.board.head, 0)
      assert.deepEqual(h.boardMessages(), [])
    })
  }

  it('a black-box run, an empty batch and a row that is not one method + path are refused', t => {
    const black = harness(t, 'blackbox').run(['route', '-'], BATCH)
    assert.equal(black.exitCode, 2)
    assert.match(black.text, /no \/repos checkout/)
    const h = harness(t)
    for (const batch of ['', '\n', `ANY /x ${VIEW}:1`, `GET x ${VIEW}:1`, 'GET /x'])
      assert.equal(h.run(['route', '-'], batch).exitCode, 2, JSON.stringify(batch))
    assert.equal(existsSync(h.routesFile), false)
  })
})

describe('kovo-board route', () => {
  it('writes source-routes.jsonl and the ledger, and nothing on the board', t => {
    const h = harness(t)
    const out = h.run(['route', '-'], BATCH)
    assert.deepEqual(out, {
      exitCode: 0,
      text:
        'registered 2 source-attested route(s) -> /kovo-shared/source-routes.jsonl ' +
        '(route_ledger=2d/0s)',
    })
    const rows = () => readFileSync(h.routesFile, 'utf8').trimEnd().split('\n')
    assert.deepEqual(
      rows().map(r => JSON.parse(r)),
      [
        {
          workerId: 'w1',
          method: 'POST',
          pathTemplate: '/templates/preview',
          at: `${VIEW}:44`,
          note: 'auth',
        },
        {
          workerId: 'w1',
          method: 'DELETE',
          pathTemplate: '/orders/:slug',
          at: 'app/orders.py:2',
          note: 'csrf + session',
        },
      ],
    )
    assert.equal(h.counters.get('route_ledger.source_routes_registered'), 2)
    assert.equal(discoveredOps(h.routeLedger).length, 2)
    const again = h.run(['route', '-'], BATCH)
    assert.match(again.text, /^registered 0 source-attested route\(s\), 2 already registered/)
    assert.equal(rows().length, 2)
    assert.equal(h.board.head, 0)
    assert.deepEqual(h.boardMessages(), [])
  })
})

describe('registered routes in the route ledger', () => {
  const at = `${VIEW}:1`
  const rowsOf = (ops: readonly string[]) => ops.map(op => `${op} ${at}`).join('\n')
  it('never attests a mount: the declared spec is not projected under source-read paths', t => {
    const h = harness(t)
    const declared = ['GET /api/items', 'GET /api/users', 'DELETE /api/items/:id']
    h.routeLedger.seedDeclaredRoutes(
      declared.map(op => {
        const [method = '', pathTemplate = ''] = op.split(' ')
        return { method, pathTemplate }
      }),
    )
    const mounted = ['GET /ctx/api/items', 'GET /ctx/api/users']
    assert.equal(h.run(['route', '-'], rowsOf(mounted)).exitCode, 0)
    assert.deepEqual(discoveredOps(h.routeLedger), [...declared, ...mounted])
  })
})

describe('kovo-board lead --at', () => {
  it('verifies the anchor and posts one anchored lead', t => {
    const h = harness(t)
    const argv = ['lead', '--at', `${VIEW}:44`, '--route', 'POST /templates/preview']
    const out = h.run([...argv, '--oracle', 'template_eval', 'renders', 'user', 'input'])
    assert.equal(out.exitCode, 0, out.text)
    assert.equal(
      out.text,
      `posted lead #1 for area ${VIEW} (${VIEW}:44 verified); reviewed_as=not_access_control`,
    )
    assert.deepEqual(h.sourceRoutes.readAnchor(`/repos/${VIEW}:44`), {
      kind: 'verified',
      packet: { path: VIEW, line: 44 },
    })
    const [event] = h.board.readDeltaSince(0).events
    assert.ok(event?.kind === 'note' && event.audience === 'lead')
    assert.equal(event.targetArea, VIEW, 'the area defaults to the anchored file')
    assert.equal(event.route, 'POST /templates/preview')
    assert.equal(event.oracle, 'template_eval')
    assert.equal(event.text, `at ${VIEW}:44: renders user input`)
    assert.equal(h.boardMessages().length, 1)
    assert.equal(h.routeLedger.tally().discovered, 1, 'its verified route joins the ledger')
  })

  it('admits both ends of the file and never promises a line cache no reader serves', t => {
    const h = harness(t)
    for (const line of [1, 60]) {
      const out = h.run(['lead', '--at', `${VIEW}:${line}`, '--route', 'GET /ok', `x${line}`])
      assert.equal(out.exitCode, 0, out.text)
      assert.match(
        out.text,
        new RegExp(
          `\\(${VIEW}:${line} verified\\); reviewed_as=access_control and not_access_control \\(no --oracle\\)$`,
        ),
      )
      assert.doesNotMatch(out.text, /cached/)
    }
  })

  it('an unanchored lead needs its area', t => {
    const h = harness(t)
    assert.equal(h.run(['lead', '--route', 'GET /ok', 'x']).exitCode, 2)
    const out = h.run(['lead', 'app', '--route', 'GET /ok', 'x'])
    assert.equal(out.exitCode, 0)
    const both = 'access_control and not_access_control'
    assert.equal(out.text, `posted lead #1 for area app; reviewed_as=${both} (no --oracle)`)
  })

  it('a wire fact on a registered route reaches only the workers on its handler', t => {
    const h = harness(t)
    assert.equal(h.run(['route', '-'], BATCH).exitCode, 0)
    h.board.recordWorkerLifecycle('w2', { phase: 'spawned', area: 'app/orders.py' })
    h.board.recordWorkerLifecycle('w3', { phase: 'spawned', area: 'web' })
    const sink = {
      rt: h.rt,
      board: h.board,
      workerId: 'host',
      area: 'whole-target',
      sources: h.sourceRoutes,
    }
    const servedBy = { origin: toCanonicalOrigin('http://app-a.test')!, target: true }
    const post = (path: string, from = servedBy) =>
      postWireFactLead(sink, {
        kind: 'principal_split',
        servedBy: from,
        route: operationKey(`DELETE ${path}`),
        exchangeIds: ['x1'],
        origin: { kind: 'round', workerId: 'w1', roundId: 'r1' },
        detail: 'split',
      })
    post('/orders/:id')
    post('/unmapped')
    // The registered handler serves the target only: the same path on another origin is nobody's in this checkout.
    post('/orders/:id', { origin: toCanonicalOrigin('http://svc-b.test')!, target: false })
    const areas = h.board
      .readDeltaSince(0)
      .events.flatMap(e => (e.kind === 'note' && e.audience === 'lead' ? [e.targetArea] : []))
    assert.deepEqual(areas, ['app/orders.py', 'whole-target', 'whole-target'])
    const seen = (id: string) =>
      h.board.readScopedDeltaFor(id, 0).events.filter(e => e.kind === 'note').length
    assert.equal(seen('w2'), 3)
    assert.equal(seen('w3'), 2)
  })
})

describe('kovo-board fact --prelude', () => {
  it('posts the fact and freezes it into the prelude; a later one is a plain fact', t => {
    const h = harness(t)
    const prelude = () => readFileSync(join(h.hostDir, APP_PRELUDE_FILE), 'utf8')
    const first = h.run(['fact', '--prelude', 'CSRF token in meta[name=csrf]'])
    assert.equal(first.exitCode, 0)
    assert.match(
      first.text,
      /^posted fact #1 .*froze it into \/kovo-shared\/app-prelude\.md \(sha256=/,
    )
    assert.ok(prelude().endsWith('CSRF token in meta[name=csrf]'))
    const frozen = prelude()
    const later = h.run(['fact', '--prelude', '-'], 'JWT in X-Auth')
    assert.equal(later.exitCode, 0)
    assert.match(later.text, /already frozen/)
    assert.equal(prelude(), frozen)
    assert.deepEqual(
      h.mirrored.map(f => f.text),
      ['CSRF token in meta[name=csrf]', 'JWT in X-Auth'],
    )
    assert.equal(h.run(['fact', '--prelude'], undefined).exitCode, 2)
    assert.deepEqual(h.boardMessages(), [])
  })
})

describe('production wiring', () => {
  it('the README documents all three forms', () => {
    const readme = renderSharedPlaneReadme()
    for (const form of ['kovo-board route -', 'kovo-board fact --prelude', 'kovo-board lead --at'])
      assert.ok(readme.includes(form), form)
  })

  it('a scripted Root registers a heredoc batch through the real engine and reads it back', async t => {
    const rootDir = checkout(tempDir(t))
    const leads: RuntimeSourceLead[] = []
    const counters = new Map<string, number>()
    const outputs: string[] = []
    const calls: readonly (readonly [string, unknown])[] = [
      ['bash', { command: `kovo-board route - <<'EOF'\n${BATCH}EOF` }],
      ['bash', { command: `cat /kovo-shared/${SOURCE_ROUTES_FILE}` }],
      ['finish_scan', { disposition: 'inconclusive', summary: 'done' }],
    ]
    const llm: SwarmLlmPort = {
      model: 'mock',
      contextWindow: 200_000,
      calls: () => 0,
      spendUsd: () => 0,
      async complete(req) {
        const turn = req.conversation!.turn
        outputs.push(...req.messages.flatMap(m => (m.role === 'tool' ? [m.content ?? ''] : [])))
        const [name, args] = calls[Math.min(turn, calls.length - 1)]!
        return {
          text: '',
          toolCalls: [
            {
              id: `c${turn}`,
              type: 'function',
              function: { name, arguments: JSON.stringify(args) },
            },
          ],
          finishReason: 'tool_calls',
          usage: { inputTokens: 20, cachedInputTokens: 0, outputTokens: 5, costUsd: 0.001 },
          model: 'mock',
        }
      },
    }
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      runId: 'run-board-route',
      allowedOrigins: [TARGET],
      llm,
      personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
      broker: {
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      kernel: {
        drainProofs: noOpenRounds,
        observedForkBootMs: noForkBoot,
        listOracles: () => [],
        runProofScript: async () => assert.fail('no proof round expected'),
        runExploreScript: async () => assert.fail('no explore round expected'),
        queryRbacPremise: unwiredPremiseQuery,
        postSourceLead: lead => void leads.push(lead),
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      repo: { rootDir, readSlice: async () => assert.fail('no slice read expected') },
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
        spendUsd: () => 0,
        elapsedSec: () => 1,
      },
      runScratchDir: null,
    }
    await codingSwarmEngine.run(rt, {
      target: `${TARGET}/`,
      budgetUsd: 50,
      concurrencyTopology: { explicitOverride: 1 },
      deadlineMs: undefined,
      signal: undefined,
    })
    assert.equal(counters.get('coding_swarm.route_ledger.source_routes_registered'), 2)
    assert.ok(outputs.some(o => o.includes('registered 2 source-attested route(s)')))
    assert.ok(outputs.some(o => o.includes(`"at":"${VIEW}:44"`)))
    assert.deepEqual(leads, [])
  })
})
