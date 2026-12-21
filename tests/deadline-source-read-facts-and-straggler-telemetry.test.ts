/**
 * Deadline-profile guards (Rung-1, <5s; raw host facts only, no cap or gate):
 *   - P1-A: a worker's shell / source reads grow `source_reads` and `reads_since_live_probe`, never
 *     `explores_since_prove` or `http_exchanges`; only `kovo-run` explores with live exchanges count as probing;
 *   - P2-C: a `finish_scan` held on running sub-workers lists each one's exact `source_reads` / `http_exchanges` /
 *     `proves` / `reads_since_live_probe`, so a zero-probe source-read straggler is visible on the first refusal.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'
import type { ExploreScriptExchange } from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type RootToolOutcome,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { RootActiveWorkerFacts } from '../src/server/engine/coding-swarm/root-worker-activity.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { observeWorkerRuntime } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { WorkerActivity } from '../src/server/engine/coding-swarm/worker-activity.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'

const ORIGIN = 'http://app.test'
const NOW = 1_000_000
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 }
const reply = (text: string, toolCalls: SwarmLlmResponse['toolCalls'] = []): SwarmLlmResponse => ({
  text,
  toolCalls,
  finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
  usage,
  model: 'mock',
})
const bash = (id: string, command: string, stdin?: string) => ({
  id,
  type: 'function' as const,
  function: { name: 'bash', arguments: JSON.stringify({ command, ...(stdin ? { stdin } : {}) }) },
})
const exchange = (n: number, status: number): ExploreScriptExchange => ({
  exchangeId: `x${n}`,
  persona: 'alice',
  method: 'GET',
  path: `/api/items/${n}`,
  status,
  bytes: 10,
  preview: '{}',
  bodyDigest: 'sha256:0',
  foreignCanaryHits: [],
})

describe('P1-A: source reads are not live-probe progress', () => {
  test('shell reads grow source_reads only; a kovo-run explore grows http_exchanges', async () => {
    const seen: SwarmLlmRequest['messages'][] = []
    const script = [
      reply('read', [bash('c1', "sed -n '1,40p' /repos/app/api.ts")]),
      reply('grep', [bash('c2', 'rg -n requireAuth /repos/app')]),
      reply('probe', [bash('c3', 'kovo-run', "await kovo.http('alice', '/api/items/1')")]),
      reply('done'),
    ]
    const llm: SwarmLlmPort = {
      model: 'mock',
      calls: () => seen.length,
      spendUsd: () => 0,
      async complete(req) {
        seen.push(req.messages.map(m => ({ ...m })))
        return script[seen.length - 1] ?? reply('done')
      },
    }
    const exchanges = [exchange(1, 200), exchange(2, 403), exchange(3, 200)]
    const base: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      allowedOrigins: [ORIGIN],
      llm,
      personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
      broker: {
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      kernel: testKernelPort({
        runExploreScript: async () => ({
          ok: true,
          exitCode: 0,
          consoleLines: [],
          notes: [],
          exchanges,
          browserExchanges: 0,
          autoSettle: NO_AUTO_SETTLE,
        }),
      }),
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      surface: { read: () => null },
      repo: null,
      sandbox: { execBash: async () => ({ exitCode: 0, stdout: 'ok\n', stderr: '' }) },
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: () => {},
        spendUsd: () => 0.1,
        elapsedSec: () => 20,
      },
    }
    const activity = new WorkerActivity()
    const rt = observeWorkerRuntime(base, activity, () => {})
    const scratch = mkdtempSync(join(tmpdir(), 'deadline-src-reads-'))
    dirs.push(scratch)
    const r = await runMinimalCodingWorker({
      role: { kind: 'child', mode: 'verify', brief: '' } as const,
      rt,
      llm,
      board: new SwarmBoard(() => {}),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:app',
      target: ORIGIN,
      sessionId: 's-w1',
      scratchDir: join(scratch, 'w1'),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 64_000,
      toolOutputMaxBytes: 16_384,
      activity,
      budgetUsd: 0.35,
      deadlineMs: NOW + 160_000,
      nowMs: () => NOW,
    })
    // Turn 5: the zero-prove verify child's first prose reply earned one raw-count notice; the second ended it.
    assert.equal(r.turns, 5)
    const notice = seen[4]!.find(m => m.content?.startsWith('[host notice] No tool called'))
    assert.match(notice?.content ?? '', /live_probes=3 prove_calls=0 source_reads=2$/)
    assert.equal(activity.sourceReads, 2)
    assert.equal(activity.httpExchanges, 3)
    assert.equal(activity.liveProbes, 3)
    assert.equal(activity.readsSinceLiveProbe, 0, 'a live exchange resets the read streak')
    const progress = seen.slice(1).map(m => m.at(-1)!.content!)
    assert.match(progress[0]!, / explores_since_prove 0 · reads_since_live_probe 1 · /)
    assert.match(progress[0]!, / source_reads 1 · live_probes 0 · /)
    // Later lines carry only the activity facts that changed (delta tail).
    assert.match(
      progress[1]!,
      / explores_since_prove 0 · reads_since_live_probe 2 · source_reads 2$/,
    )
    assert.match(progress[2]!, / explores_since_prove 1 · reads_since_live_probe 0 · /)
    assert.match(progress[2]!, / live_2xx 2 · live_4xx 1 · probes_since_prove 3 · live_probes 3$/)
    assert.doesNotMatch(
      progress[2]!,
      /source_reads|prove_calls/,
      'unchanged facts are not repeated',
    )
  })
})

/** Project a live `WorkerActivity` the way `SwarmWorkerPool.activeFacts` does. */
const factsOf = (workerId: string, turns: number, a: WorkerActivity): RootActiveWorkerFacts => ({
  workerId,
  turns,
  sourceReads: a.sourceReads,
  readsSinceLiveProbe: a.readsSinceLiveProbe,
  httpExchanges: a.httpExchanges,
  browserExchanges: a.browserExchanges,
  proveCalls: a.proveCalls,
})

function rootHarness(workers: () => readonly RootActiveWorkerFacts[]) {
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => true,
    stopWorker: () => 'not_running',
    activeChildren: () => workers().length,
    uncollectedReports: () => 0,
    activeWorkerFacts: workers,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
      lastByWorker: new Map(),
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: [] }),
    sourceModulesProgress: () => ({ inspected: 0, total: 0, dirsTouched: 0, dirsTotal: 0 }),
    unprobedRouteFamilies: () => [],
    routeCoverage: () => ({
      unprovedLive2xxOps: [],
      routeStrataGaps: [],
      untouchedDirs: [],
      unprobedRoutes: [],
      notFoundOnlyRoutes: [],
      observedLivePrefixes: [],
      unprefixedNotFoundOnly: [],
      thrashRoutes: [],
    }),
    spendUsd: () => 0.5,
    elapsedSec: () => 60,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: { budgetUsd: 5, deadlineMs: NOW + 600_000, concurrencyTopology: { explicitOverride: 4 } },
    board: new SwarmBoard(() => {}),
    host,
    rootId: 'root',
    now: () => NOW,
  })
  const finish = () =>
    root.dispatch({
      id: 'f',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 'done' }),
      },
    })
  return { root, counters, finish }
}

const textOf = (r: RootToolOutcome): string => (r.kind === 'output' ? r.text : '')

describe('P2-C: a held finish_scan exposes per-worker straggler facts', () => {
  test('every refusal lists exact source_reads vs http_exchanges of each running worker', async () => {
    const straggler = new WorkerActivity()
    for (let i = 0; i < 7; i += 1) straggler.noteCommand()
    const prober = new WorkerActivity()
    prober.noteCommand()
    prober.noteExplore([exchange(1, 200), exchange(2, 401)], 1)
    prober.noteProveAttempt()
    const h = rootHarness(() => [factsOf('w1', 9, straggler), factsOf('w2', 4, prober)])
    const held = textOf(await h.finish())
    assert.ok(held.startsWith('[host facts] finish_scan not applied: sub-worker results'), held)
    assert.ok(
      held.endsWith(
        '\nworker_activity=[' +
          'w1: turns=9 source_reads=7 http_exchanges=0 browser_exchanges=0 proves=0 reads_since_live_probe=7; ' +
          'w2: turns=4 source_reads=1 http_exchanges=2 browser_exchanges=1 proves=1 reads_since_live_probe=0]',
      ),
      held,
    )
    straggler.noteCommand()
    const again = textOf(await h.finish())
    assert.ok(
      again.includes('w1: turns=9 source_reads=8 http_exchanges=0 '),
      'live, not a snapshot',
    )
    assert.equal(h.counters.filter(c => c === 'root.finish.refused_children_in_flight').length, 2)
    assert.equal(h.root.disposition, null)
  })
})
