/**
 * Council #49 Move 6A Rung-1 gate (< 5s): autonomous actionable raw frontier facts for the Universal Root Agent.
 *
 *   (a) every Root `[host progress]` footer splits `proves_run` and `confirmed` into
 *       `N (authz=A non_authz=B)` by the shared non-AuthZ oracle classifier (engine wiring + orchestrator render);
 *   (b) C87 M2: the one-shot reflection is deleted; the footer carries `refused_writes=<n>` / `unsent_operations=<n>` and `finish-facts.json` EVERY
 *       open refused write (zero `(+N more)`, no `_truncated` counter), in neutral wording (no exit nudge);
 *   (c) call #1 of `finish_scan` is accepted on every state (the former `no_proves` / `no_confirmed` matrix);
 *   (d) the footer stays append-only: every Root request is a byte-identical prefix of the next.
 */
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it } from 'node:test'
import { RunSurfaceLedger } from '../src/server/core/coverage/run-surface-ledger.ts'
import type {
  KovoEngineConfig,
  ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { codingSwarmEngine } from '../src/server/engine/coding-swarm/coordinator-engine.ts'
import { FINISH_FACTS_FILE } from '../src/server/engine/coding-swarm/root-finish-telemetry.ts'
import {
  RootOrchestrator,
  type OracleClassSplit,
  type RootOrchestrationHost,
} from '../src/server/engine/coding-swarm/root-orchestration.ts'
import type { RefusedWriteRow } from '../src/server/engine/coding-swarm/refused-write-lead.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  MinimalSwarmRuntime,
  SwarmLlmPort,
  SwarmLlmRequest,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { emptySurfaceHost } from './helpers/root-surface-host.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const ORIGIN = 'http://127.0.0.1:9'
const ROOT = 'coordinator'
const NOW = 1_000_000
const EXIT_NUDGE = /finish_scan again|to finish|or continue/

const refused = (n: number): RefusedWriteRow[] =>
  Array.from({ length: n }, (_, i) => ({
    method: 'POST',
    pathTemplate: `/api/r${i}`,
    refusal: { kind: 'shared_recon_destructive' },
  }))

interface Facts {
  proves?: OracleClassSplit
  confirmed?: OracleClassSplit
  refused?: readonly RefusedWriteRow[]
  anchoredDirs?: readonly string[]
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
    provesRun: () => f.proves ?? { authz: 2, nonAuthz: 1 },
    confirmed: () => f.confirmed ?? { authz: 0, nonAuthz: 0 },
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
    refusedWrites: () => f.refused ?? refused(3),
    anchoredDirs: () => f.anchoredDirs ?? ['src/'],
    liveSourceDirs: () => ({ kind: 'listed', dirs: new Set(['lib/', 'src/']) }),
    spendUsd: () => f.spendUsd ?? 0.5,
    mainPartMoney: () => moneyLeft(2, f.spendUsd ?? 0.5),
    elapsedSec: () => f.elapsedSec ?? 100,
    counter: name => void counters.push(name),
  }
  const root = new RootOrchestrator({
    cfg: {
      budgetUsd: 2,
      deadlineMs: NOW + (f.secondsLeft ?? 500) * 1000,
      concurrencyTopology: { explicitOverride: 3 },
    },
    board: new SwarmBoard(),
    host,
    rootId: ROOT,
    hostMemory: () => ({ memAvailableBytes: 64 * 1024 ** 3, standbyReserveBytes: 0 }),
    leadPacket: () => null,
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
      'left=$1.50 (75%) / 500s active_children=2 idle_worker_slots=0 max_children=2 active_provers=2 ' +
      'proves_run=7 (authz=4 non_authz=3) ' +
      'confirmed=3 (authz=1 non_authz=2) refused_writes=3 anchored_dirs=1/2 ' +
      'route_ledger=0d/0s unsent_operations=0 live_routes=0 verbs_sent(GET=0 POST=0 PUT=0 PATCH=0 DELETE=0) ' +
      'declared_spec_ops=0'
    assert.equal(root.hostFacts(), expected)
    assert.equal(root.hostFacts(), expected, 'same facts render byte-identically')
  })
})

const ACCEPTED = { kind: 'finished', disposition: 'inconclusive', summary: 's' } as const

/** Accept call #1 with the run plane bound; returns the spilled `refusedWrites` rows. */
async function acceptAndSpill(h: ReturnType<typeof orchestrator>): Promise<RefusedWriteRow[]> {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-raw-frontier-'))
  try {
    h.root.bindSharedPlane({ hostDir: dir, mountedAt: '/kovo-shared' })
    assert.deepEqual(await h.finish(), ACCEPTED)
    const raw = readFileSync(join(dir, FINISH_FACTS_FILE), 'utf8')
    assert.doesNotMatch(raw, /more\)/)
    return JSON.parse(raw).refusedWrites
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

describe('C49 6A (b) / C87 M2: raw open-work facts ride the footer and the spill, never a reflection', () => {
  it('spills all 12 refused writes unclipped on an accepted call #1 (no truncation counter)', async () => {
    const h = orchestrator({ refused: refused(12) })
    const footer = h.root.hostFacts()
    assert.match(
      footer,
      / active_children=0 idle_worker_slots=2 max_children=2 proves_run=3 \(authz=2 non_authz=1\) .* refused_writes=12 /,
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

  it('elides an empty refused-write list from the footer and spills it empty', async () => {
    const h = orchestrator({ refused: [], anchoredDirs: ['lib/', 'src/'] })
    const footer = h.root.hostFacts()
    assert.match(footer, / anchored_dirs=2\/2 route_ledger=0d\/0s /)
    assert.doesNotMatch(footer, /refused_writes=/)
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
      ['nothing refused', { refused: [], anchoredDirs: ['lib/', 'src/'] }],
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
  surfaceLedger: RunSurfaceLedger,
  o: { deadlineMs?: number } = {},
) {
  const seen: Seen[] = []
  const llm: SwarmLlmPort = {
    model: 'mock',
    contextWindow: 200_000,
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      const { id, turn } = req.conversation!
      assert.equal(id, ROOT, 'ONE continuous Root session: an accepted finish never opens another')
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
      drainProofs: noOpenRounds,
      observedForkBootMs: noForkBoot,
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {}, // no durable run board in this harness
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
    repo: sourceRepoPort(),
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(50, 0),
      elapsedSec: () => 1,
    },
    runScratchDir: null,
    surfaceLedger,
  }
  const cfg: KovoEngineConfig = {
    target: `${ORIGIN}/`,
    budgetUsd: 50,
    concurrencyTopology: { explicitOverride: 1 },
    deadlineMs: o.deadlineMs,
    signal: undefined,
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

describe('C49 6A: engine wiring (real coordinator engine, append-only)', () => {
  it('(a)+(d) splits kernel proves and board confirmations by oracle class in every footer', async () => {
    const { seen, result, counters } = await runEngine(
      new Set(['cross_tenant_read']),
      new RunSurfaceLedger(),
    )
    assert.equal(seen.length, 3, 'two proves, then the accepted finish (no reflection)')
    assert.equal(counters.get('coding_swarm.root.finish.reflection.confirmed'), undefined)
    assert.match(
      appended(seen, 1),
      / proves_run=1 \(authz=1 non_authz=0\) confirmed=1 \(authz=1 non_authz=0\) /,
    )
    // Delta footer: the second footer carries only the changed prove tally (confirmed is unchanged).
    assert.match(appended(seen, 2), / proves_run=2 \(authz=1 non_authz=1\)/)
    // The open work under each footer states the same tally, off the run's own round ledger.
    assert.match(appended(seen, 1), /\n\[host facts\] proves by class: authz=1, non_authz=0\n/)
    assert.match(appended(seen, 2), /\n\[host facts\] proves by class: authz=1, non_authz=1(\n|$)/)
    assert.doesNotMatch(appended(seen, 2), / confirmed=/)
    assert.equal(result.confirmedCount, 1)
    assert.equal(result.nonAuthzConfirmedCount, 0)
    assertKvPrefix(seen)
  })

  it('(b)+(d) counts every unsent operation in the footer and accepts call #1 with 13 unsent', async () => {
    const ledger = new RunSurfaceLedger()
    for (let i = 0; i < 13; i += 1)
      ledger.recordDiscovery({
        source: 'served_spec',
        origin: ORIGIN,
        method: 'GET',
        path: `/api/o${i}/items`,
      })
    const deadlineMs = Date.now() + 600_000
    const { seen, counters } = await runEngine(new Set(), ledger, { deadlineMs })
    assert.equal(
      seen.length,
      3,
      'two proves, then the accepted finish (no reflection, no frontier hold)',
    )
    // The session's first footer is full; the next carries only changed facts (DJ-BL5 delta footer).
    const first = appended(seen, 1)
    assert.match(first, / active_children=0 idle_worker_slots=0 max_children=0 proves_run=1 /)
    assert.match(first, / route_ledger=13d\/0s unsent_operations=13 /)
    const footer = appended(seen, 2)
    assert.match(footer, / proves_run=2 \(authz=1 non_authz=1\)/)
    assert.match(footer, / active_children=0 idle_worker_slots=0 proves_run=2 /)
    assert.doesNotMatch(footer, /max_children=|unsent_operations=/)
    assert.doesNotMatch(footer, EXIT_NUDGE)
    for (const gone of [
      'root.finish.reflection.no_confirmed',
      'root.finish.refused_tier0_unattempted',
      'root.reflection.tier0_open_truncated',
      'root.reflection.tier0_unattempted_truncated',
    ])
      assert.equal(counters.get(`coding_swarm.${gone}`), undefined, gone)
    // The accepted finish ends the run's ONE Root session even with 13 operations unsent and runway left.
    assert.equal(counters.get('coding_swarm.root.finish.inconclusive'), 1)
    assertKvPrefix(seen)
  })
})
