/**
 * Council #49 Move 6A Rung-1 gate (< 5s): autonomous actionable raw frontier facts for the Universal Root Agent.
 *
 *   (a) every Root `[host progress]` footer splits `proves_run` and `confirmed` into
 *       `N (authz=A non_authz=B)` by the shared non-AuthZ oracle classifier (engine wiring + orchestrator render);
 *   (b) the one-shot `finish_scan` reflection inlines the first 10 open tier-0 obligations, the first 3 unprobed `$0`
 *       sink leads (only when present) and ends on neutral wording (no exit nudge);
 *   (c) WHEN the reflection fires is unchanged (`no_proves` / `no_confirmed` matrix, once per run);
 *   (d) the footer and reflection stay append-only: every Root request is a byte-identical prefix of the next.
 */
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { describe, it } from 'node:test'
import type { CoverageSummary } from '../src/server/core/coverage/coverage-summary.ts'
import type {
  KovoEngineConfig,
  ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import {
  RootOrchestrator,
  type OracleClassSplit,
  type RootFrontierLead,
  type RootOrchestrationHost,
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
  modules?: { inspected: number; total: number }
  spendUsd?: number
  elapsedSec?: number
  secondsLeft?: number
  activeChildren?: number
}

function orchestrator(f: Facts) {
  const counters: string[] = []
  let landed = 0
  const host: RootOrchestrationHost = {
    launch: () => assert.fail('no launch expected'),
    isRunning: () => false,
    activeChildren: () => f.activeChildren ?? 0,
    uncollectedReports: () => 0,
    waitForWorkers: async () => '{}',
    provesRun: () => {
      const base = f.proves ?? { authz: 2, nonAuthz: 1 }
      return { authz: base.authz + landed, nonAuthz: base.nonAuthz }
    },
    confirmed: () => f.confirmed ?? { authz: 0, nonAuthz: 0 },
    unresolvedTransportErrorProves: () => 0,
    repeatedRejectClasses: () => [],
    forbiddenShare: () => ({ forbidden: 0, sends: 0 }),
    authenticatedPersonaSends: () => [],
    personaExchanges: () => [],
    // Once the Root proves, every listed tier-0 lead carries a settled attempt.
    openFrontier: () => ({
      tier0Open: (f.tier0Open ?? leads(3)).map(l => (landed > 0 ? { ...l, attempts: 1 } : l)),
    }),
    sourceModulesProgress: () => f.modules ?? { inspected: 1, total: 4 },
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
  /** The Root proves the listed tier-0 leads (work between two `finish_scan` calls). */
  const prove = (): void => void (landed += 1)
  return { root, counters, finish, prove }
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

describe('C49 6A (b): the one-shot reflection inlines raw frontier facts with neutral wording', () => {
  it('shows the first 10 tier-0 obligations, counting the omitted rest (no sink-lead line)', async () => {
    const { counters, finish } = orchestrator({ tier0Open: leads(12) })
    const out = await finish()
    assert.equal(out.kind, 'output')
    const lines = (out.kind === 'output' ? out.text : '').split('\n')
    assert.equal(lines.length, 4)
    assert.match(
      lines[0]!,
      /^\[host facts\] finish_scan not applied yet \(one reflection per run\): /,
    )
    assert.match(
      lines[0]!,
      / active_children=0 idle_worker_slots=2 max_children=2 proves_run=3 \(authz=2 non_authz=1\) /,
    )
    const tier0 = Array.from({ length: 10 }, (_, i) => `GET /api/r${i} oracle=idor`).join('; ')
    assert.equal(lines[1], `[host facts] tier0_open: ${tier0} (+2 more)`)
    assert.equal(
      lines[2],
      '[host facts] runway_unexploited: board_leads_unclaimed=0 tier0_open_rejected_agent_side=0 repeated_reject_classes=none',
    )
    assert.equal(
      lines[3],
      '[host facts] tier0_unattempted=12: finish_scan is applied once every tier-0 obligation was attempted, ' +
        'the runway left cannot fund one more prove at the realized usd_per_prove / sec_per_prove, or ' +
        'the runway spent since the last tier-0 attempt reaches tier0_unattempted_cost.',
    )
    assert.doesNotMatch(lines.join('\n'), EXIT_NUDGE)
    assert.deepEqual(
      counters.filter(c => c.startsWith('root.reflection.')),
      ['root.reflection.tier0_open_truncated'],
    )
  })

  it('reports an empty tier-0 frontier', async () => {
    const { counters, finish } = orchestrator({
      tier0Open: [],
      modules: { inspected: 3, total: 4 },
    })
    const out = await finish()
    const text = out.kind === 'output' ? out.text : ''
    assert.deepEqual(text.split('\n').slice(1), [
      '[host facts] tier0_open: none',
      '[host facts] runway_unexploited: board_leads_unclaimed=0 tier0_open_rejected_agent_side=0 repeated_reject_classes=none',
      '[host facts] the next finish_scan call with an explicit disposition is accepted.',
    ])
    assert.equal(
      counters.some(c => c.endsWith('_truncated')),
      false,
    )
  })
})

describe('C49 6A (c) / 6B: the reflection fires whenever budget and time remain', () => {
  const reflects = async (f: Facts): Promise<string | null> => {
    const { root, counters, finish, prove } = orchestrator(f)
    const out = await finish()
    if (out.kind === 'finished') {
      assert.equal(root.disposition, 'inconclusive')
      return null
    }
    const reason = counters.find(c => c.startsWith('root.finish.reflection.'))
    prove()
    assert.deepEqual(await finish(), {
      kind: 'finished',
      disposition: 'inconclusive',
      summary: 's',
    })
    return reason?.slice('root.finish.reflection.'.length) ?? 'missing'
  }
  const zero = { authz: 0, nonAuthz: 0 }

  it('reflects once on any state with budget + time left (label = raw-state telemetry only)', async () => {
    const cases: [string, Facts, string | null][] = [
      ['no proves, budget + time left', { proves: zero }, 'no_proves'],
      ['non-authz proves count as proves', { proves: { authz: 0, nonAuthz: 1 } }, 'no_confirmed'],
      ['no proves, window over', { proves: zero, secondsLeft: 0 }, null],
      ['no proves, budget spent', { proves: zero, spendUsd: 2 }, null],
      ['zero confirmed + untouched surface', {}, 'no_confirmed'],
      ['authz confirmed', { confirmed: { authz: 1, nonAuthz: 0 } }, 'confirmed'],
      ['non-authz confirmed', { confirmed: { authz: 0, nonAuthz: 1 } }, 'confirmed'],
      [
        'surface fully touched',
        { tier0Open: [], modules: { inspected: 4, total: 4 } },
        'no_confirmed',
      ],
      ['half the budget spent', { spendUsd: 1 }, 'no_confirmed'],
      ['half the window elapsed', { elapsedSec: 500, secondsLeft: 500 }, 'no_confirmed'],
    ]
    for (const [label, facts, want] of cases) assert.equal(await reflects(facts), want, label)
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
  o: { deadlineMs?: number; onProve?: () => void } = {},
) {
  const seen: Seen[] = []
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      assert.equal(id, ROOT)
      seen.push({ turn, req, snapshot: req.messages.map(m => JSON.stringify(m)) })
      if (turn === 0) return reply([prove('cross_tenant_read')])
      if (turn === 1) return reply([prove('compute_expr')])
      // A finish_scan hold (unattempted tier-0 obligations) is answered with one more prove.
      const lastTurn = req.messages.slice(req.messages.findLastIndex(m => m.role === 'assistant'))
      const held = lastTurn.some(m =>
        (m.content ?? '').includes('finish_scan not applied: tier0_unattempted='),
      )
      return reply([held ? prove('compute_expr') : finishCall])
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
      postSourceLead: () => {}, // no durable run board in this harness
      prove: async input => ({
        confirmed: false,
        oracle: input.oracle,
        reasonCode: 'insufficient',
      }),
      listOracles: () => [],
      runProofScript: async (input: ProofScriptInput) => {
        o.onProve?.()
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
    vault: { listTemplates: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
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
  return { seen, counters, result }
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
        sourceModules: { total: 0, inspected: 0, uninspected: [], gatesCompletion: false },
      }) as unknown as CoverageSummary
    const { seen, result, counters } = await runEngine(new Set(['cross_tenant_read']), empty)
    assert.equal(
      seen.length,
      4,
      'confirmed > 0 still reflects once (C49 6B), then the accepted finish',
    )
    assert.equal(counters.get('coding_swarm.root.finish.reflection.confirmed'), 1)
    assert.match(
      appended(seen, 1),
      / proves_run=1 \(authz=1 non_authz=0\) confirmed=1 \(authz=1 non_authz=0\) /,
    )
    assert.match(
      appended(seen, 2),
      / proves_run=2 \(authz=1 non_authz=1\) confirmed=1 \(authz=1 non_authz=0\) /,
    )
    assert.equal(result.confirmedCount, 1)
    assert.equal(result.nonAuthzConfirmedCount, 0)
    assertKvPrefix(seen)
  })

  it('(b)+(d) inlines the ledger tier-0 frontier in the reflection; sink leads stay a host-summary fact', async () => {
    let pending = [
      ...Array.from({ length: 11 }, (_, i) =>
        obligation({ tier: 0, kind: 'blackbox_frontier', attempts: 0, i }),
      ),
      obligation({ tier: 1, kind: 'sink_hypothesis', attempts: 2, i: 20 }),
      obligation({ tier: 1, kind: 'sink_hypothesis', attempts: 0, i: 21 }),
    ]
    const summary = () =>
      ({
        frontier: { pending, blocked: [] },
        sourceModules: { total: 2, inspected: 2, uninspected: [], gatesCompletion: false },
      }) as unknown as CoverageSummary
    // Once the held Root proves, the host ledger settles its attempts on the tier-0 obligations.
    let proves = 0
    const onProve = () => {
      proves += 1
      if (proves === 3) pending = pending.map(p => (p.tier === 0 ? { ...p, attempts: 1 } : p))
    }
    const deadlineMs = Date.now() + 600_000
    const { seen, counters } = await runEngine(new Set(), summary, { deadlineMs, onProve })
    assert.equal(
      seen.length,
      6,
      'one reflection, one unattempted-tier-0 hold, one prove, then the accepted finish',
    )
    const reflected = appended(seen, 3)
    const tier0 = Array.from({ length: 10 }, (_, i) => `GET /api/o${i} oracle=idor`).join('; ')
    assert.ok(reflected.includes(`[host facts] tier0_open: ${tier0} (+1 more)\n`), reflected)
    assert.equal(reflected.includes('unprobed_sink_leads'), false)
    assert.match(
      reflected,
      / active_children=0 idle_worker_slots=0 max_children=0 proves_run=2 \(authz=1 non_authz=1\) /,
    )
    assert.doesNotMatch(reflected, EXIT_NUDGE)
    assert.equal(counters.get('coding_swarm.root.finish.reflection.no_confirmed'), 1)
    const held = appended(seen, 4)
    assert.match(
      held,
      /\[host facts\] finish_scan not applied: tier0_unattempted=11 \(since the previous finish_scan: proves_since=0 /,
    )
    assert.ok(held.includes(`[host facts] tier0_unattempted: ${tier0} (+1 more)\n`), held)
    assert.equal(counters.get('coding_swarm.root.finish.refused_tier0_unattempted'), 1)
    assert.equal(counters.get('coding_swarm.root.reflection.tier0_open_truncated'), 1)
    assert.equal(counters.get('coding_swarm.root.reflection.tier0_unattempted_truncated'), 1)
    assert.equal(counters.get('coding_swarm.root.finish.inconclusive'), 1)
    assertKvPrefix(seen)
  })
})
