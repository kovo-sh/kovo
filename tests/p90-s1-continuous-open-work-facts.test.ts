/**
 * The Root reads its open work on every turn, before any `finish_scan` (< 5s, $0):
 *   - each served write and each served read with an open claim is named with its open claim
 *     classes under the `[host progress]` line, by changed row afterwards, and none of them holds a `finish_scan`;
 *   - each file with a registered route shows how many operations are registered there beside the line ranges `bash`
 *     results really served a session, so one registered route never reads as a covered file.
 * Real ledger, adapter, sink, orchestrator, worker loop and shell; only the model and the container boundary are fakes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import {
  FRESH_ROLE_PROGRESS,
  roleProgressFacts,
} from '../src/server/engine/coding-swarm/root-session.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { RunSurfaceAdapter } from '../src/server/engine/coding-swarm/seam-surface-adapter.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { closingVerdictOf } from './helpers/closing-verdict.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { declareClosedSchema } from './helpers/closed-schema.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const ORIGIN = 'http://app-a.test'
const NOW = 1_000_000

function harness(t: TestContext) {
  const dir = mkdtempSync(join(tmpdir(), 'p90-s1-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const repoRoot = join(dir, 'repo')
  mkdirSync(join(repoRoot, 'src'), { recursive: true })
  const surface = new RunSurfaceLedger()
  const adapter = new RunSurfaceAdapter({
    ...{ target: ORIGIN, ledger: surface, counter: () => {}, onAnomaly: () => {} },
    personas: ['alice', 'bob'].map(id => ({ id, authenticated: true })),
  })
  const run = createSwarmRunLedger()
  const { sourceRoutes } = run
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: {
        policySealed: 0,
        notApplicable: 0,
        noRound: 0,
        hostUnarmed: 0,
        kernelOpen: 0,
        transient: 0,
      },
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    ...emptySurfaceHost(),
    surfaceTally: () => adapter.tally(),
    routeCoverage: () => ({ ...adapter.coverage(), anchoredDirs: [], unvisitedDirs: [] }),
    spendUsd: () => 1,
    mainPartMoney: () => moneyLeft(10, 1),
    elapsedSec: () => 60,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 10, deadlineMs: 600_000, concurrencyTopology: { explicitOverride: 2 } },
    board: new SwarmBoard(),
    host,
    rootId: 'root',
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
    now: () => 0,
  })
  const plane = { hostDir: join(dir, 'shared'), mountedAt: '/kovo-shared' }
  root.bindSharedPlane(plane)
  sourceRoutes.bind({ repoRoot, plane, routeLedger: adapter, spillRouteCoverage: () => {} })
  let n = 0
  const answer = (method: string, path: string, persona: string, status: number): void => {
    const id = `x${++n}`
    const sent = surface.recordExchange({
      ...{ origin: ORIGIN, method, path, persona, status, exchangeId: id, authenticated: true },
      ...{
        locationTemplate: null,
        credentialBearing: { kind: 'none' } as const,
        wireObservedServedIdParams: [],
        attestedOwners: [],
      },
      ...{ universe: { kind: 'canonical' }, workerId: 'w1', roundId: id, liveExemplar: null },
    })
    assert.equal(sent.kind, 'recorded')
  }
  const judge = (
    method: string,
    path: string,
    persona: string,
    oracle = 'intra_tenant_rbac',
  ): void => {
    const out = surface.recordProve({
      ...{ origin: ORIGIN, method, path, persona, oracle },
      ...{ attestedOwners: [], wireObservedServedIdParams: [], ...closingVerdictOf(oracle) },
    })
    assert.equal(out.kind, 'recorded')
  }
  let shown = FRESH_ROLE_PROGRESS
  /** The `[host facts]` line on `key` the Root's next turn carries (`null`: the turn says nothing of it). */
  const turn = (key: 'unproved_served_claims' | 'route_files'): string | null => {
    const { text, state } = roleProgressFacts(
      { kind: 'root', brief: '', orchestrator: root },
      () => {},
      shown,
      null,
    )
    shown = state
    const head = `[host facts] ${key}=`
    const lines = text.split('\n').filter(l => l.startsWith(head))
    assert.ok(lines.length <= 1, text)
    return lines[0]?.slice(head.length) ?? null
  }
  /** Settle every family of an operation whose inputs a spec declares. */
  const settle = (method: string, path: string, persona: string): void => {
    declareClosedSchema(surface, ORIGIN, `${method} ${path}`)
    for (const oracle of [
      'intra_tenant_rbac',
      'xss_stored',
      'header_contract',
      'sensitive_disclosure',
    ])
      judge(method, path, persona, oracle)
  }
  return { dir, repoRoot, plane, run, root, counters, answer, judge, settle, turn }
}

const finish = (root: RootOrchestrator) =>
  root.dispatch({
    id: 'f',
    type: 'function',
    function: {
      name: 'finish_scan',
      arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
    },
  })

describe('open claims on served operations', () => {
  const FAMILIES = '(authz,input_execution,header_contract)'
  const ALICE = 'coverage=single_persona_2xx served=alice untested=anonymous,bob'
  const ALL = `${FAMILIES} ${ALICE} proves=0`
  const READ_FAMILIES = '(authz,input_execution,header_contract,disclosure)'

  test('a write and each served read are named before finish_scan, whose call #1 is accepted', async t => {
    const h = harness(t)
    assert.equal(h.turn('unproved_served_claims'), null)
    for (const persona of ['alice', 'bob']) h.answer('GET', '/orders/7', persona, 200)
    const BOTH = 'coverage=cross_persona_2xx served=alice,bob untested=anonymous proves=0'
    h.answer('POST', '/notes', 'alice', 201)
    h.answer('GET', '/profile', 'alice', 200) // one persona alone is named too
    assert.equal(
      h.turn('unproved_served_claims'),
      `3 [POST /notes ${ALL}; GET /orders/:id ${READ_FAMILIES} ${BOTH}; GET /profile ${READ_FAMILIES} ${ALICE} proves=0]`,
    )
    assert.equal((await finish(h.root)).kind, 'finished')
    assert.deepEqual(
      h.counters.filter(c => /held|refused/.test(c)),
      [],
    )
  })

  test('later turns state only the rows that changed, and none once nothing did', t => {
    const h = harness(t)
    h.answer('POST', '/notes', 'alice', 201)
    h.answer('PATCH', '/orders/7', 'alice', 200)
    const next = () => h.turn('unproved_served_claims')
    assert.equal(next(), `2 [POST /notes ${ALL}; PATCH /orders/:id ${ALL}]`)
    assert.equal(next(), null)
    h.judge('POST', '/notes', 'alice')
    h.answer('DELETE', '/orders/7', 'alice', 204)
    const LEFT = `(input_execution,header_contract) ${ALICE} proves=1`
    assert.equal(next(), `3 +[POST /notes ${LEFT}; DELETE /orders/:id ${ALL}]`)
    h.settle('POST', '/notes', 'alice')
    assert.equal(next(), '2 -[POST /notes]')
    for (const method of ['PATCH', 'DELETE']) h.settle(method, '/orders/7', 'alice')
    assert.equal(next(), 'none')
    assert.equal(next(), null)
  })
})

/** A controller of `n` handlers, five lines each; closing lines repeat, as real code does. */
const controller = (name: string, n: number): string =>
  Array.from(
    { length: n },
    (_, i) => `\napp.on('${name}${i}', req => {\n  const id = req.${name}${i}\n  return id\n})\n`,
  ).join('')

/** One real worker session whose `bash` runs in the checkout, one command per turn. */
async function runCommands(h: ReturnType<typeof harness>, commands: readonly string[]) {
  let turn = 0
  const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 }
  const llm: SwarmLlmPort = {
    model: 'mock',
    calls: () => turn,
    spendUsd: () => 0,
    async complete() {
      const command = commands[turn++]
      const fn = { name: 'bash', arguments: JSON.stringify({ command }) }
      return command === undefined
        ? { text: 'done', toolCalls: [], finishReason: 'stop', usage, model: 'mock' }
        : {
            ...{ text: '', finishReason: 'tool_calls', usage, model: 'mock' },
            toolCalls: [{ id: `c${turn}`, type: 'function', function: fn }],
          }
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    hostRuntime: liveRuntimeAtWall(() => NOW),
    allowedOrigins: [ORIGIN],
    llm,
    personas: [],
    broker: {
      send: async () => ({ status: 200, headers: {}, body: '{}' }),
      factLogCount: () => 0,
    },
    kernel: testKernelPort({}),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    sandbox: {
      execBash: async ({ command }) => {
        const r = spawnSync('bash', ['-c', command], { cwd: h.repoRoot, encoding: 'utf8' })
        return inlineSandboxExecResult({ exitCode: r.status ?? 1, stdout: r.stdout })
      },
    },
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: () => {},
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(1, 0),
      elapsedSec: () => 1,
    },
  }
  await runMinimalCodingWorker({
    role: { kind: 'subworker', duty: 'prover', brief: '' },
    ...{ rt, llm: endsByTask(llm), board: new SwarmBoard(), ledger: h.run },
    ...{ workerId: 'w1', area: 'src', target: ORIGIN, sessionId: 's-w1' },
    ...hostOnlySession(join(h.dir, 'w1')),
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: 16_384,
    runway: { kind: 'bounded', budgetUsd: 1, deadlineMs: () => NOW + 160_000 },
  })
}

describe('route files', () => {
  const setup = (t: TestContext) => {
    const h = harness(t)
    writeFileSync(join(h.repoRoot, 'src/orders.js'), controller('order', 8))
    writeFileSync(join(h.repoRoot, 'src/notes.js'), controller('note', 4))
    const batch =
      'GET /orders src/orders.js:2\nPOST /orders src/orders.js:7\nGET /notes src/notes.js:2'
    assert.equal(h.run.sourceRoutes.registerRoutes('w1', batch).kind, 'registered')
    return h
  }
  const UNREAD = '2 [src/notes.js ops=1 read=none; src/orders.js ops=2 read=none]'

  test('state registered operations beside the ranges really read, unread files included', async t => {
    const h = setup(t)
    assert.equal(h.turn('route_files'), UNREAD)
    await runCommands(h, ["sed -n '1,10p' src/orders.js", 'cd src && sed -n 21,30p orders.js'])
    assert.equal(h.turn('route_files'), '2 +[src/orders.js ops=2 read=1-10,21-30/40]')
    await h.root.flushRouteCoverage()
    const spilled = JSON.parse(readFileSync(join(h.plane.hostDir, 'route-coverage.json'), 'utf8'))
    assert.deepEqual(spilled.route_files, [
      { path: 'src/notes.js', registeredOperations: 1, read: null },
      {
        path: 'src/orders.js',
        registeredOperations: 2,
        read: {
          totalLines: 40,
          ranges: [
            { start: 1, end: 10 },
            { start: 21, end: 30 },
          ],
        },
      },
    ])
  })

  test('numbered and searched lines count; what a pipe dropped or a listing named does not', async t => {
    const h = setup(t)
    await runCommands(h, [
      'ls src/orders.js && wc -l src/orders.js',
      'cat src/orders.js | grep -c return',
      'cat src/notes.js | grep "})"', // the same line closes every handler: it shows no place
    ])
    assert.equal(h.turn('route_files'), UNREAD)
    await runCommands(h, [
      "grep -rn 'req.order3' src",
      "grep -n -A1 'req.order5' src/orders.js",
      'nl -ba src/notes.js | sed -n 6,8p',
    ])
    assert.equal(
      h.turn('route_files'),
      '2 +[src/notes.js ops=1 read=6-8/20; src/orders.js ops=2 read=18-18,28-29/40]',
    )
  })

  test('a whole read of several files is one range each', async t => {
    const h = setup(t)
    await runCommands(h, ['for f in src/orders.js src/notes.js; do echo "== $f"; cat $f; done'])
    assert.equal(
      h.turn('route_files'),
      '2 [src/notes.js ops=1 read=1-20/20; src/orders.js ops=2 read=1-40/40]',
    )
  })
})
