/**
 * Council #49 Move 6A Rung-1 gate (< 5s): autonomous actionable raw frontier facts for the Universal Root Agent.
 *
 *   (a) every Root `[host progress]` footer splits `proves_run` and `confirmed` into
 *       `N (authz=A non_authz=B)` by the shared non-AuthZ oracle classifier (engine wiring + orchestrator render);
 *   (b) C87 M2: the one-shot reflection is deleted; the footer carries `tier0_open=<n>` and `finish-facts.json` EVERY
 *       open tier-0 row (zero `(+N more)`, no `_truncated` counter), in neutral wording (no exit nudge);
 *   (c) call #1 of `finish_scan` is accepted on every state (the former `no_proves` / `no_confirmed` matrix);
 *   (d) the footer stays append-only: every Root request is a byte-identical prefix of the next.
 */
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import type { CoverageSummary } from '../src/server/core/coverage/coverage-summary.ts'
import type {
  KovoEngineConfig,
  ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { FINISH_FACTS_FILE } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type OracleClassSplit,
  type RootFrontierLead,
  type RootOrchestrationHost,
  type SourceModulesProgress,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ROOT = 'coordinator'
const NOW = 1_000_000
const EXIT_NUDGE = /finish_scan again|to finish|or continue/

const lead = (i: number, handlerRef: string | null = null): RootFrontierLead => ({
  key: `k-r${i}`,
  parentKey: null,
  method: 'GET',
  pathTemplate: `/api/r${i}`,
  oracleFamily: 'idor',
  handlerRef,
  attempts: 0,
  outcome: 'open',
})
const leads = (n: number, handlerRef: string | null = null) =>
  Array.from({ length: n }, (_, i) => lead(i, handlerRef))

interface Facts {
  proves?: OracleClassSplit
  confirmed?: OracleClassSplit
  tier0Open?: readonly RootFrontierLead[]
  modules?: SourceModulesProgress
  spendUsd?: number
  elapsedSec?: number
  secondsLeft?: number
  activeChildren?: number
}

function orchestrator(f: Facts) {
  const counters: string[] = []
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    stopWorker: () => 'not_running',
    activeChildren: () => f.activeChildren ?? 0,
    uncollectedReports: () => 0,
    activeWorkerFacts: () => [],
    waitForWorkers: async () => ({ text: '{}', reports: 0, openLeads: 0 }),
    provesRun: () => f.proves ?? { authz: 2, nonAuthz: 1 },
    confirmed: () => f.confirmed ?? { authz: 0, nonAuthz: 0 },
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    proveRejects: () => ({
      split: { notApplicable: 0, gap: 0, transient: 0 },
      lastByWorker: new Map(),
    }),
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    openFrontier: () => ({ tier0Open: f.tier0Open ?? leads(3) }),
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
      concurrencyTopology: { explicitOverride: 3 },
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

describe('C49 6A (a): [host progress] splits proves_run and confirmed by oracle class', () => {
  it('renders exact authz / non_authz splits, deterministically', () => {
    const { root } = orchestrator({
      proves: { authz: 4, nonAuthz: 3 },
      confirmed: { authz: 1, nonAuthz: 2 },
      activeChildren: 2,
    })
    const expected =
      'left=$1.50 (75%) / 500s active_children=2 idle_worker_slots=0 max_children=2 proves_run=7 (authz=4 non_authz=3) ' +
      'confirmed=3 (authz=1 non_authz=2) tier0_open=3 source_modules=1/4'
    assert.equal(root.hostFacts(), expected)
    assert.equal(root.hostFacts(), expected, 'same facts render byte-identically')
  })
})

const ACCEPTED = { kind: 'finished', disposition: 'inconclusive', summary: 's' } as const

/** Accept call #1 with the run plane bound; returns the spilled `tier0Open` rows. */
async function acceptAndSpill(h: ReturnType<typeof orchestrator>): Promise<RootFrontierLead[]> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-raw-frontier-'))
  try {
    h.root.bindSharedPlane({ hostDir: dir, mountedAt: '/kovo-shared' })
    assert.deepEqual(await h.finish(), ACCEPTED)
    const raw = readFileSync(join(dir, FINISH_FACTS_FILE), 'utf8')
    assert.doesNotMatch(raw, /more\)/)
    return JSON.parse(raw).tier0Open
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('C49 6A (b) / C87 M2: raw frontier facts ride the footer and the spill, never a reflection', () => {
  it('spills all 12 tier-0 obligations unclipped on an accepted call #1 (no truncation counter)', async () => {
    const h = orchestrator({ tier0Open: leads(12) })
    const footer = h.root.hostFacts()
    assert.match(
      footer,
      / active_children=0 idle_worker_slots=2 max_children=2 proves_run=3 \(authz=2 non_authz=1\) .* tier0_open=12 /,
    )
    assert.doesNotMatch(footer, EXIT_NUDGE)
    const spilled = await acceptAndSpill(h)
    assert.deepEqual(
      spilled.map(l => l.pathTemplate),
      Array.from({ length: 12 }, (_, i) => `/api/r${i}`),
    )
    assert.equal(
      h.counters.some(c => c.endsWith('_truncated') || c.startsWith('root.finish.reflection')),
      false,
      h.counters.join(','),
    )
  })

  it('reports an empty tier-0 frontier', async () => {
    const h = orchestrator({
      tier0Open: [],
      modules: { inspected: 3, total: 4, dirsTouched: 0, dirsTotal: 0 },
    })
    assert.match(h.root.hostFacts(), / tier0_open=0 source_modules=3\/4$/)
    assert.deepEqual(await acceptAndSpill(h), [])
  })
})

describe('C49 6A (c) / C87 M2: call #1 of finish_scan is accepted on every state', () => {
  const zero = { authz: 0, nonAuthz: 0 }

  it('accepts at once with or without budget + time left (no reflection label)', async () => {
    const cases: [string, Facts][] = [
      ['no proves, budget + time left', { proves: zero }],
      ['non-authz proves count as proves', { proves: { authz: 0, nonAuthz: 1 } }],
      ['no proves, window over', { proves: zero, secondsLeft: 0 }],
      ['no proves, budget spent', { proves: zero, spendUsd: 2 }],
      ['zero confirmed + untouched surface', {}],
      ['authz confirmed', { confirmed: { authz: 1, nonAuthz: 0 } }],
      ['non-authz confirmed', { confirmed: { authz: 0, nonAuthz: 1 } }],
      [
        'surface fully touched',
        { tier0Open: [], modules: { inspected: 4, total: 4, dirsTouched: 0, dirsTotal: 0 } },
      ],
      ['half the budget spent', { spendUsd: 1 }],
      ['half the window elapsed', { elapsedSec: 500, secondsLeft: 500 }],
    ]
    for (const [label, facts] of cases) {
      const { root, counters, finish } = orchestrator(facts)
      assert.deepEqual(await finish(), ACCEPTED, label)
      assert.equal(root.disposition, 'inconclusive', label)
      assert.equal(
        counters.some(c => c.startsWith('root.finish.reflection')),
        false,
        label,
      )
    }
  })
})

// ---- (a) + (b) + (d) through the REAL production engine ----

let seq = 0
function reply(calls: readonly [string, unknown][]): SwarmLlmResponse {
  return {
    text: '',
    toolCalls: calls.map(([name, args]) => ({
      id: `c${++seq}`,
      type: 'function' as const,
      function: { name, arguments: JSON.stringify(args) },
    })),
    finishReason: 'tool_calls',
    usage: { inputTokens: 20, cachedInputTokens: 10, outputTokens: 5, costUsd: 0.001 },
    model: 'mock',
  }
}
const prove = (oracle: string): [string, unknown] => [
  'bash',
  { command: `kovo-run --prove ${oracle} --op "GET /api/items/2"`, stdin: 'proof script' },
]
const finishCall: [string, unknown] = ['finish_scan', { disposition: 'inconclusive', summary: 'd' }]

interface Seen {
  readonly turn: number
  readonly req: SwarmLlmRequest
  readonly snapshot: readonly string[]
}

async function runEngine(
  confirmOracles: ReadonlySet<string>,
  summary: () => CoverageSummary,
  o: { deadlineMs?: number } = {},
) {
  const seen: Seen[] = []
  // Later outer waves (`coordinator.w<n>`) finish on their first turn; `seen` keeps wave 1's Root only.
  const laterWaves: string[] = []
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length + laterWaves.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      if (id !== ROOT) {
        assert.match(id, /^coordinator\.w\d+$/)
        laterWaves.push(id)
        return reply([finishCall])
      }
      seen.push({ turn, req, snapshot: req.messages.map(m => JSON.stringify(m)) })
      if (turn === 0) return reply([prove('cross_tenant_read')])
      if (turn === 1) return reply([prove('compute_expr')])
      return reply([finishCall])
    },
  }
  const counters = new Map<string, number>()
  let receipts = 0
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    runId: 'run-c49-6a',
    allowedOrigins: [ORIGIN],
    llm,
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {}, // no durable run board in this harness
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
      listOracles: () => [],
      runProofScript: async (input: ProofScriptInput) => {
        return confirmOracles.has(input.oracle)
          ? {
              confirmed: true,
              oracle: input.oracle,
              round: 2,
              receiptId: `r${++receipts}`,
              receipt: {},
            }
          : { confirmed: false, oracle: input.oracle, round: 2, reasonCode: 'insufficient' }
      },
      runExploreScript: async () => assert.fail('no explore expected'),
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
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
    getCoverageSummary: summary,
  }
  const cfg: KovoEngineConfig = {
    target: `${ORIGIN}/`,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: 1 },
    ...(o.deadlineMs === undefined ? {} : { deadlineMs: o.deadlineMs }),
  }
  const result = await codingSwarmEngine.run(rt, cfg)
  return { seen, laterWaves, counters, result }
}

/** Every message appended to Root request `i` since request `i - 1`, joined. */
const appended = (list: readonly Seen[], i: number): string =>
  list[i]!.req.messages.slice(i === 0 ? 0 : list[i - 1]!.req.messages.length)
    .map(m => m.content ?? '')
    .join('\n')

function assertKvPrefix(list: readonly Seen[]): void {
  for (let i = 1; i < list.length; i++) {
    const prev = list[i - 1]!.snapshot
    assert.deepEqual(
      list[i]!.snapshot.slice(0, prev.length),
      prev,
      `Root turn ${i}: prefix rewritten`,
    )
    assert.equal(JSON.stringify(list[i]!.req.tools), JSON.stringify(list[0]!.req.tools))
  }
}

const obligation = (o: { tier: 0 | 1; kind: string; attempts: number; i: number }) => ({
  key: `k${o.i}`,
  tier: o.tier,
  outcome: 'open',
  kind: o.kind,
  attempts: o.attempts,
  method: 'GET',
  pathTemplate: `/api/o${o.i}`,
  oracleFamily: 'idor',
  handlerRef: o.kind === 'sink_hypothesis' ? `src/h${o.i}.ts` : null,
  parentKey: null,
})

describe('C49 6A: engine wiring (real coordinator engine, append-only)', () => {
  it('(a)+(d) splits kernel proves and board confirmations by oracle class in every footer', async () => {
    const empty = () =>
      ({
        frontier: { pending: [], blocked: [] },
        sourceModules: {
          total: 0,
          inspected: 0,
          uninspected: [],
          gatesCompletion: false,
          dirsTouched: 0,
          dirsTotal: 0,
        },
      }) as unknown as CoverageSummary
    const { seen, result, counters } = await runEngine(new Set(['cross_tenant_read']), empty)
    assert.equal(seen.length, 3, 'two proves, then the accepted finish (no reflection)')
    assert.equal(counters.get('coding_swarm.root.finish.reflection.confirmed'), undefined)
    assert.match(
      appended(seen, 1),
      / proves_run=1 \(authz=1 non_authz=0\) confirmed=1 \(authz=1 non_authz=0\) /,
    )
    // Delta footer: the second footer carries only the changed prove tally (confirmed is unchanged).
    assert.match(appended(seen, 2), / proves_run=2 \(authz=1 non_authz=1\)/)
    assert.doesNotMatch(appended(seen, 2), / confirmed=/)
    assert.equal(result.confirmedCount, 1)
    assert.equal(result.nonAuthzConfirmedCount, 0)
    assertKvPrefix(seen)
  })

  it('(b)+(d) carries the ledger tier-0 count in every footer and accepts call #1 with 11 unattempted', async () => {
    const pending = [
      ...Array.from({ length: 11 }, (_, i) =>
        obligation({ tier: 0, kind: 'blackbox_frontier', attempts: 0, i }),
      ),
      obligation({ tier: 1, kind: 'sink_hypothesis', attempts: 2, i: 20 }),
      obligation({ tier: 1, kind: 'sink_hypothesis', attempts: 0, i: 21 }),
    ]
    const summary = () =>
      ({
        frontier: { pending, blocked: [] },
        sourceModules: {
          total: 2,
          inspected: 2,
          uninspected: [],
          gatesCompletion: false,
          dirsTouched: 0,
          dirsTotal: 0,
        },
      }) as unknown as CoverageSummary
    const deadlineMs = Date.now() + 600_000
    const { seen, laterWaves, counters } = await runEngine(new Set(), summary, { deadlineMs })
    assert.equal(
      seen.length,
      3,
      'two proves, then the accepted finish (no reflection, no tier-0 hold)',
    )
    // The session's first footer is full; the next carries only changed facts (DJ-BL5 delta footer).
    const first = appended(seen, 1)
    assert.match(first, / active_children=0 idle_worker_slots=0 max_children=0 proves_run=1 /)
    assert.match(first, / tier0_open=11 source_modules=2\/2/)
    const footer = appended(seen, 2)
    assert.match(footer, / proves_run=2 \(authz=1 non_authz=1\)/)
    assert.doesNotMatch(footer, /active_children=|tier0_open=/)
    assert.equal(footer.includes('unprobed_sink_leads'), false)
    assert.doesNotMatch(footer, EXIT_NUDGE)
    for (const gone of [
      'root.finish.reflection.no_confirmed',
      'root.finish.refused_tier0_unattempted',
      'root.reflection.tier0_open_truncated',
      'root.reflection.tier0_unattempted_truncated',
    ])
      assert.equal(counters.get(`coding_swarm.${gone}`), undefined, gone)
    // Wave 1 left 11 tier-0 obligations open with runway: wave 2 opens, settles nothing new and ends the search.
    assert.deepEqual(laterWaves, ['coordinator.w2'])
    assert.equal(counters.get('coding_swarm.root.wave.launched'), 1)
    assert.equal(counters.get('coding_swarm.root.wave.settled_no_progress'), 1)
    assert.equal(counters.get('coding_swarm.root.finish.inconclusive'), 2)
    assertKvPrefix(seen)
  })
})
