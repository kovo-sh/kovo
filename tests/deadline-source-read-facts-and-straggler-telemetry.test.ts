/**
 * Deadline-profile guards (Rung-1, <5s; raw host facts only, no cap or gate):
 *   - P1-A: a worker's shell / source reads grow `source_reads` and `reads_since_live_probe`, never
 *     `explores_since_prove` or `http_exchanges`; only `kovo-run` explores with live exchanges count as probing;
 *   - P2-C: a `finish_scan` held on running sub-workers is one raw `[host facts]` line (live `active_children`),
 *     never a per-worker ranking: per-worker activity reaches the Root through `wait_for_workers.workers`.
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

function rootHarness(activeChildren: () => number) {
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => {},
    isRunning: () => true,
    stopWorker: () => 'not_running',
    activeChildren,
    uncollectedReports: () => 0,
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: 0, nonAuthz: 0 }),
    confirmed: () => ({ authz: 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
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

describe('P2-C: a held finish_scan is one raw host-facts line', () => {
  test('every refusal names the live active_children and no per-worker activity line', async () => {
    let active = 2
    const h = rootHarness(() => active)
    const held = textOf(await h.finish())
    assert.ok(held.startsWith('[host facts] finish_scan not applied: sub-worker results'), held)
    assert.match(held, /active_children=2 uncollected_reports=0;/)
    assert.doesNotMatch(held, /worker_activity=/)
    active = 1
    assert.match(textOf(await h.finish()), /active_children=1 /, 'live, not a snapshot')
    assert.equal(h.counters.filter(c => c === 'root.finish.refused_children_in_flight').length, 2)
    assert.equal(h.root.disposition, null)
  })
})
