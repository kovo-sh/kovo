/**
 * C47-MWPI W1-S4 Rung-1 gate (< 5s): the fused Universal Root Agent cutover. A deterministic scripted LLM drives the
 * REAL production engine (`codingSwarmEngine`: floor, ONE Root session of the shared worker loop, `RootOrchestrator`,
 * `SwarmWorkerPool`, real board / ledger) over an in-memory host runtime:
 *
 *   - `ex2` regression: a Turn-7 text-only narration does NOT end the Root (`root.narration_only >= 1`), the first
 *     `finish_scan` on `proves_run === 0` is accepted (no reflection, C87 M2), and a solo topology (`max_children === 0`) still
 *     offers `spawn_worker` (refused with raw host facts); the Root probes directly (`root.direct_kovo_run`) and reads
 *     host facts every turn (`root.host_facts_injected`); the typed disposition is recorded once;
 *   - KV-prefix immutability: every Root request's message list is a byte-identical prefix of the next one, and the
 *     Root tool list is byte-identical on every turn;
 *   - `audit` children produce ZERO kernel explore / broker exchanges (`kovo-run` refused), `verify` children probe
 *     live (`worker.mode_audit` / `worker.mode_verify`), and a Root `message_worker` note reaches its child through the
 *     child's scoped board view (`board.scoped_delivery`);
 *   - `SAAS-EARLY-STOP-REFLECTION (c)`: every Root `[host progress]` footer carries the raw coverage counts
 *     `confirmed=<n> (authz=<n> non_authz=<n>) tier0_open=<n> source_modules=<inspected>/<total>` from the host
 *     coverage ledger (append-only);
 *   - C87 M2 (supersedes C49 Move 6B and `SAAS-EARLY-STOP-REFLECTION (a)`): the one-shot reflection is deleted; with
 *     no sub-worker in flight the first valid `finish_scan` is accepted whatever confirmed / tier-0 / budget share.
 */
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { CoverageSummary } from '../src/server/core/coverage/coverage-summary.ts'
import type {
  CoverageObligation,
  KovoEngineConfig,
  ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  RootOrchestrator,
  type RootOrchestrationHost,
  type SourceModulesProgress,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { ROOT_SESSION_TOOLS } from '../src/server/engine/coding-swarm/root-session.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { terminalDispositionOf } from '../src/server/engine/coding-swarm/types.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ROOT = 'coordinator'

let seq = 0
function reply(text: string, calls: readonly [string, unknown][] = []): SwarmLlmResponse {
  return {
    text,
    toolCalls: calls.map(([name, args]) => ({
      id: `c${++seq}`,
      type: 'function' as const,
      function: { name, arguments: JSON.stringify(args) },
    })),
    finishReason: calls.length > 0 ? 'tool_calls' : 'stop',
    usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.001 },
    model: 'mock',
  }
}
const bash = (command: string, stdin?: string): [string, unknown] => [
  'bash',
  stdin === undefined ? { command } : { command, stdin },
]

interface Seen {
  readonly id: string
  readonly turn: number
  readonly req: SwarmLlmRequest
  readonly snapshot: readonly string[]
}
type Script = (id: string, turn: number, req: SwarmLlmRequest) => Promise<SwarmLlmResponse>

function scriptedLlm(script: Script) {
  const seen: Seen[] = []
  const port: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      seen.push({ id, turn, req, snapshot: req.messages.map(m => JSON.stringify(m)) })
      await new Promise(r => setImmediate(r))
      return script(id, turn, req)
    },
  }
  return { port, seen }
}

function runtime(llm: SwarmLlmPort) {
  const counters = new Map<string, number>()
  const exploreScripts: string[] = []
  let receipts = 0
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'run-c47-w1-s4',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [
      { id: 'alice', authenticated: true, tenant: null, role: null },
      { id: 'bob', authenticated: true, tenant: null, role: null },
    ],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {}, // no durable run board in this harness
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
      listOracles: () => ['cross_tenant_read'],
      runProofScript: async (input: ProofScriptInput) => ({
        confirmed: true,
        oracle: input.oracle,
        round: 2,
        receiptId: `rcpt-${++receipts}`,
        receipt: {},
      }),
      runExploreScript: async input => {
        exploreScripts.push(input.script)
        return {
          ok: true,
          exitCode: 0 as const,
          consoleLines: [],
          notes: [],
          exchanges: [
            {
              exchangeId: `x${exploreScripts.length}`,
              persona: 'alice',
              method: 'GET',
              path: '/api/items/2',
              status: 200,
              bytes: 2,
              preview: '{}',
              bodyDigest: 'sha256:0',
              foreignCanaryHits: [],
            },
          ],
          browserExchanges: 0,
          autoSettle: NO_AUTO_SETTLE,
        }
      },
    },
    vault: {
      listTemplates: () => [{ method: 'GET', pathTemplate: '/api/items/:id', opId: 'getItem' }],
      listConcreteGets: () => [],
      roleDenialCount: () => 0,
    },
    surface: { read: () => null },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      elapsedSec: () => 1,
    },
    runScratchDir: null,
  }
  return { rt, counters, exploreScripts }
}

const run = (rt: MinimalSwarmRuntime, cfg: Partial<KovoEngineConfig>) =>
  codingSwarmEngine.run(rt, { target: `${ORIGIN}/`, budgetUsd: 50, ...cfg })

const toolNames = (req: SwarmLlmRequest): string[] => (req.tools ?? []).map(t => t.function.name)
/** Every message appended to `list[i]` since the previous request of the same conversation, joined. */
const appended = (list: readonly Seen[], i: number): string =>
  list[i]!.req.messages.slice(i === 0 ? 0 : list[i - 1]!.req.messages.length)
    .map(m => m.content ?? '')
    .join('\n')

/** Every Root request is a byte-identical prefix of the next one, with the byte-identical tool list. */
function assertRootKvPrefix(seen: readonly Seen[]): void {
  const list = seen.filter(s => s.id === ROOT)
  assert.ok(list.length > 1, 'the Root served more than one turn')
  list.forEach((s, i) => assert.equal(s.turn, i, 'Root turn index'))
  for (let i = 1; i < list.length; i++) {
    const prev = list[i - 1]!.snapshot
    assert.deepEqual(
      list[i]!.snapshot.slice(0, prev.length),
      prev,
      `Root turn ${i}: prefix rewritten`,
    )
    assert.equal(
      JSON.stringify(list[i]!.req.tools),
      JSON.stringify(list[0]!.req.tools),
      `Root turn ${i}: tool list drifted`,
    )
  }
}

describe('C47-MWPI W1-S4: fused Universal Root Agent cutover', () => {
  it('ex2: a Turn-7 narration never ends the Root; the first proves_run=0 finish_scan is accepted', async () => {
    const { port, seen } = scriptedLlm(async (id, turn) => {
      assert.equal(id, ROOT, 'a solo Root run serves the Root conversation only')
      if (turn === 0)
        return reply('', [bash('kovo-run', "await kovo.http('alice', '/api/items/2')")])
      if (turn === 1)
        return reply('', [['spawn_worker', { mode: 'verify', area: 'src/api', brief: 'b' }]])
      if (turn < 6) return reply('', [bash('ls /kovo-scratch')])
      if (turn === 6) return reply('I have reviewed the main surface and will summarize next.')
      return reply('', [['finish_scan', { disposition: 'verified', summary: 'covered' }]])
    })
    const { rt, counters } = runtime(port)
    await run(rt, { concurrencyTopology: { explicitOverride: 1 } })
    const rootTurns = seen.filter(s => s.id === ROOT)
    assert.equal(
      rootTurns.length,
      8,
      'narration at turn 7, then the accepted finish (no reflection)',
    )
    assert.match(appended(rootTurns, 7), /\[host notice\] No tool called \(narration only\)\./)
    assert.ok((counters.get('coding_swarm.root.narration_only') ?? 0) >= 1)
    assert.equal(counters.get('coding_swarm.root.finish.reflection'), undefined)
    assert.equal(counters.get('coding_swarm.root.finish.reflection.no_proves'), undefined)
    assert.equal(counters.get('coding_swarm.root.finish.verified'), 1)
    assert.equal(terminalDispositionOf(Object.fromEntries(counters)), 'verified')
    // max_children === 0: spawn_worker stays in the schema and is refused with raw host facts.
    assert.ok(toolNames(rootTurns[0]!.req).includes('spawn_worker'))
    assert.deepEqual(
      toolNames(rootTurns[0]!.req),
      ROOT_SESSION_TOOLS.map(t => t.function.name),
    )
    assert.match(
      appended(rootTurns, 2),
      /\[host facts\] spawn_worker refused: active_children=0 max_children=0/,
    )
    assert.equal(counters.get('coding_swarm.root.spawn.refused_full'), 1)
    assert.equal(counters.get('coding_swarm.root.direct_kovo_run'), 1)
    assert.ok((counters.get('coding_swarm.root.host_facts_injected') ?? 0) > 0)
    assert.ok(
      appended(rootTurns, 1).includes(
        'active_children=0 idle_worker_slots=0 max_children=0 proves_run=0 (authz=0 non_authz=0) ' +
          'confirmed=0 (authz=0 non_authz=0) persona_exchanges=alice:2,bob:1 tier0_open=0 source_modules=0/0 ' +
          'unprobed_route_families=1 untested_strata_ops=1 no_write_sibling=1 route_coverage=',
      ),
    )
    assert.equal(counters.get('coding_swarm.root.coverage_facts_untracked'), 1)
    assert.equal(counters.get('coding_swarm.peak_concurrency'), 1)
    assert.ok((counters.get('coding_swarm.llm.prefix_cache_hit_turns') ?? 0) >= 8)
    assertRootKvPrefix(seen)
  })

  it('audit children run the full Script API; verify children probe; Root messages arrive via the scoped board', async () => {
    let releaseW2 = (): void => {}
    const w2Gate = new Promise<void>(r => (releaseW2 = r))
    let w2Opened = (): void => {}
    const w2Served = new Promise<void>(r => (w2Opened = r))
    const { port, seen } = scriptedLlm(async (id, turn, req) => {
      if (id === 'w1') {
        if (turn === 0) return reply('', [bash('kovo-run', 'audit-probe')])
        return reply('audit summary: probed once')
      }
      if (id === 'w2') {
        if (turn === 0) {
          w2Opened() // its opening board snapshot is taken: the Root message must arrive scoped
          return reply('', [bash('kovo-run', 'verify-probe')])
        }
        if (turn === 1) {
          await w2Gate
          return reply('', [bash('ls /kovo-scratch')])
        }
        assert.match(
          req.messages.map(m => m.content ?? '').join('\n'),
          /note \(coordinator -> w2\) focus on item ownership/,
        )
        return reply('verify summary')
      }
      assert.equal(id, ROOT)
      switch (turn) {
        case 0:
          return reply('', [
            ['spawn_worker', { mode: 'audit', area: 'src/api', brief: 'read handlers' }],
          ])
        case 1:
          return reply('', [
            ['spawn_worker', { mode: 'verify', area: 'src/web', brief: 'probe items' }],
          ])
        case 2:
          await w2Served
          return reply('', [
            ['message_worker', { workerId: 'w2', message: 'focus on item ownership' }],
          ])
        case 3:
          releaseW2()
          return reply('', [['wait_for_workers', { waitSec: 0.05 }]])
        default: {
          // finish_scan is held while sub-worker results are undelivered: collect them first.
          const lastTurn = req.messages.slice(
            req.messages.findLastIndex(m => m.role === 'assistant'),
          )
          if (
            lastTurn.some(m => (m.content ?? '').includes('sub-worker results not delivered yet'))
          )
            return reply('', [['wait_for_workers', { waitSec: 0.05 }]])
          return reply('', [['finish_scan', { disposition: 'inconclusive', summary: 'done' }]])
        }
      }
    })
    const { rt, counters, exploreScripts } = runtime(port)
    await run(rt, { concurrencyTopology: { explicitOverride: 3 } })
    assert.equal(
      exploreScripts.filter(s => s.includes('audit-probe')).length,
      1,
      'audit child: kovo-run is never egress-blocked',
    )
    assert.equal(
      exploreScripts.filter(s => s.includes('verify-probe')).length,
      1,
      'verify child probes live',
    )
    assert.equal(counters.get('coding_swarm.worker.audit_kovo_run_egress'), 1)
    assert.equal(counters.get('coding_swarm.worker.audit_kovo_run_refused'), undefined)
    assert.equal(counters.get('coding_swarm.worker.mode_audit'), 1)
    assert.equal(counters.get('coding_swarm.worker.mode_verify'), 1)
    assert.ok((counters.get('coding_swarm.board.scoped_delivery') ?? 0) > 0)
    assert.equal(counters.get('coding_swarm.peak_concurrency'), 3)
    const w1 = seen.filter(s => s.id === 'w1')
    assert.doesNotMatch(appended(w1, 1), /audit-mode worker has no target egress/)
    assert.deepEqual(toolNames(w1[0]!.req), ['bash'], 'a child is offered exactly [bash]')
    const [w1System, w1Opening] = w1[0]!.req.messages.map(m => m.content ?? '')
    assert.ok(
      w1System!.startsWith('You are a source audit worker'),
      'audit child: child_audit head',
    )
    assert.doesNotMatch(
      w1Opening!,
      /probe live with kovo-run|kovo-run --prove|resolve the live surface with kovo-run/,
      'audit opening never instructs kovo-run',
    )
    const w2Opening = seen.find(s => s.id === 'w2')!.req.messages[1]!.content ?? ''
    assert.match(
      w2Opening,
      /probe your area live with kovo-run/,
      'verify child keeps the live opening tail',
    )
    assert.ok(
      seen.some(s => s.id === 'w2' && s.turn === 2),
      'w2 read the Root message in the same session',
    )
    assert.equal(terminalDispositionOf(Object.fromEntries(counters)), 'inconclusive')
    assertRootKvPrefix(seen)
  })

  it('SAAS (c): every Root footer carries the host coverage ledger counts (append-only)', async () => {
    const obligation = (key: string, tier: 0 | 1): CoverageObligation =>
      ({
        key,
        tier,
        outcome: 'open',
        kind: 'blackbox_frontier',
        handlerRef: null,
        parentKey: null,
        attempts: 0,
      }) as unknown as CoverageObligation
    let inspected = 1
    const summary = (): CoverageSummary =>
      ({
        frontier: {
          pending: [obligation('a', 0), obligation('b', 0), obligation('c', 1)],
          blocked: [],
        },
        sourceModules: {
          total: 4,
          inspected,
          uninspected: [],
          gatesCompletion: false,
          dirsTouched: 0,
          dirsTotal: 0,
        },
      }) as unknown as CoverageSummary
    const { port, seen } = scriptedLlm(async (_id, turn) => {
      if (turn === 0)
        return reply('', [bash('kovo-run', "await kovo.http('alice', '/api/items/2')")])
      inspected = 3
      if (turn === 1) return reply('', [bash('ls /kovo-scratch')])
      return reply('', [['finish_scan', { disposition: 'inconclusive', summary: 'done' }]])
    })
    const { rt, counters } = runtime(port)
    await run(
      { ...rt, getCoverageSummary: summary },
      { concurrencyTopology: { explicitOverride: 1 } },
    )
    const rootTurns = seen.filter(s => s.id === ROOT)
    const footer = (n: number) =>
      ` confirmed=0 (authz=0 non_authz=0) persona_exchanges=alice:2,bob:1 tier0_open=2 source_modules=${n}/4 unprobed_route_families=1` +
      ' untested_strata_ops=1 no_write_sibling=1 route_coverage=' // alice-only GET /api/items/:id: bob's stratum and write siblings unsent
    assert.ok(appended(rootTurns, 1).includes(footer(1)))
    assert.ok(appended(rootTurns, 1).endsWith('/route-coverage.json'))
    // After a session's first footer only the runway and changed facts ride the line (DJ-BL5 delta footer).
    assert.match(appended(rootTurns, 2), / · left=\S+ \(\d+%\) \/ \S+ source_modules=3\/4$/)
    assert.equal(counters.get('coding_swarm.root.coverage_facts_untracked'), undefined)
    assertRootKvPrefix(seen)
  })
})

/** A bare `RootOrchestrator` over fixed host facts (the C87 M2 no-reflection unit gate). */
function orchestrator(f: {
  provesRun?: number
  confirmed?: number
  tier0Open?: number
  modules?: SourceModulesProgress
  spendUsd?: number
  elapsedSec?: number
  secondsLeft?: number
}) {
  const NOW = 1_000_000
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => 0,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => ({ authz: f.provesRun ?? 2, nonAuthz: 0 }),
    confirmed: () => ({ authz: f.confirmed ?? 0, nonAuthz: 0 }),
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
      lastByWorker: new Map(),
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({
      tier0Open: Array.from({ length: f.tier0Open ?? 3 }, (_, i) => ({
        key: `k-t${i}`,
        parentKey: null,
        method: 'GET',
        pathTemplate: `/api/t${i}`,
        oracleFamily: 'idor',
        handlerRef: null,
        attempts: 0,
        outcome: 'open' as const,
      })),
    }),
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
    sourceModulesProgress: () =>
      f.modules ?? { inspected: 1, total: 4, dirsTouched: 0, dirsTotal: 0 },
    spendUsd: () => f.spendUsd ?? 0.5,
    elapsedSec: () => f.elapsedSec ?? 100,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 2,
      deadlineMs: NOW + (f.secondsLeft ?? 500) * 1000,
      concurrencyTopology: { explicitOverride: 1 },
    },
    board: new SwarmBoard(() => {}),
    host,
    rootId: ROOT,
    now: () => NOW,
  })
  const finish = () =>
    root.dispatch({
      id: 'f',
      type: 'function',
      function: {
        name: 'finish_scan',
        arguments: JSON.stringify({ disposition: 'inconclusive', summary: 's' }),
      },
    })
  return { root, counters, finish }
}

const ACCEPTED = { kind: 'finished', disposition: 'inconclusive', summary: 's' } as const

describe('C87 M2: no reflection, the first finish_scan is accepted', () => {
  it('accepts call #1 on confirmed=0 with budget, window and 3 open tier-0 leads left', async () => {
    const { root, counters, finish } = orchestrator({})
    assert.equal(
      root.hostFacts(),
      'left=$1.50 (75%) / 500s active_children=0 idle_worker_slots=0 max_children=0 proves_run=2 (authz=2 non_authz=0) ' +
        'confirmed=0 (authz=0 non_authz=0) tier0_open=3 source_modules=1/4',
    )
    assert.deepEqual(await finish(), ACCEPTED)
    assert.equal(root.disposition, 'inconclusive')
    assert.equal(
      counters.some(c => c.startsWith('root.finish.reflection')),
      false,
    )
  })

  it('accepts call #1 regardless of confirmed / surface / budget share', async () => {
    const cases = {
      confirmed: { confirmed: 1 },
      'surface fully touched': {
        tier0Open: 0,
        modules: { inspected: 4, total: 4, dirsTouched: 0, dirsTotal: 0 },
      },
      'half the budget spent': { spendUsd: 1 },
      'half the window elapsed': { elapsedSec: 500, secondsLeft: 500 },
    }
    for (const [label, facts] of Object.entries(cases))
      assert.deepEqual(await orchestrator(facts).finish(), ACCEPTED, label)
  })

  it('accepts the first finish_scan at once when the budget or the window is exhausted', async () => {
    const cases = {
      'budget spent': { spendUsd: 2 },
      'window over': { secondsLeft: 0 },
    }
    for (const [label, facts] of Object.entries(cases)) {
      const { root, counters, finish } = orchestrator(facts)
      assert.deepEqual(await finish(), ACCEPTED, label)
      assert.equal(root.disposition, 'inconclusive', label)
      assert.equal(counters.includes('root.finish.reflection'), false, label)
    }
  })
})
