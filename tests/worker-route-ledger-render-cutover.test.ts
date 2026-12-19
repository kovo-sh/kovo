/**
 * Worker route-ledger render cutover (`<5s`, `$0`, real `runMinimalCodingWorker` over a scripted kernel):
 *
 *   (a) an explore round served through the run's `SwarmRouteLedger` (`foldExploreRound`, the coordinator's wrap)
 *       renders the ledger's in-round differential and the round-facts footer in the round's host `notes`, appends
 *       `/kovo-shared/route-ledger.jsonl`, and leaves no per-worker `route-observations.jsonl` / `[diff]` footer;
 *   (b) `WorkerActivity` retires an unproved structural signal only on a SETTLED, METHOD-EXACT verdict: never on a
 *       bare attempt, a setup gap, an unkeyed prove or a same-path verdict of another method;
 *   (c) the worker's own `[host progress]` tail carries `last_reject` (latest non-settling disposition), cleared by a
 *       confirm, and the pool's runtime observer threads the prove input (opId) into that disposition.
 */
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { foldExploreRound } from '../src/server/engine/coding-swarm/kovo-run-diff.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  ROUTE_LEDGER_FILE,
  SwarmRouteLedger,
} from '../src/server/engine/coding-swarm/swarm-route-ledger.ts'
import { observeWorkerRuntime } from '../src/server/engine/coding-swarm/swarm-worker-loop.ts'
import { WorkerActivity } from '../src/server/engine/coding-swarm/worker-activity.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'

const TARGET = 'http://app.test'
const dirs: string[] = []
const fresh = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-route-ledger-cutover-'))
  dirs.push(d)
  return d
}
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

let seq = 0
const ex = (
  persona: string,
  method: string,
  path: string,
  status: number,
): ExploreScriptExchange => ({
  exchangeId: `ex-${++seq}`,
  persona,
  method,
  path,
  status,
  bytes: 4,
  preview: '',
  bodyDigest: `sha256:${seq}`,
  foreignCanaryHits: [],
})

const PERSONAS = [
  { id: 'admin', authenticated: true, tenant: 't1', role: 'admin' },
  { id: 'member', authenticated: true, tenant: 't1', role: null },
] as const

function runtime(explore: ExploreScriptOutcome, counter: (n: string) => void): MinimalSwarmRuntime {
  const ledger = new SwarmRouteLedger({
    target: TARGET,
    counter,
    personas: PERSONAS,
    onAnomaly: () => {},
  })
  const base: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    personas: PERSONAS,
    broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
    kernel: {
      queryRbacPremise: unwiredPremiseQuery,
      postSourceLead: () => {},
      prove: async i => ({
        confirmed: false,
        oracle: i.oracle,
        reasonCode: 'insufficient_evidence',
      }),
      listOracles: () => ['intra_tenant_rbac'],
      runProofScript: async i => ({ confirmed: false, oracle: i.oracle, round: 1 as const }),
      runExploreScript: async input =>
        foldExploreRound({
          ledger,
          input,
          outcome: explore,
          personas: PERSONAS,
          sessionWorkerId: 'root',
          counter,
        }),
    },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: null,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: { recordCounter: counter, spendUsd: () => 0, elapsedSec: () => 1 },
    surface: { read: () => null },
  }
  return base
}

describe('(a) explore rounds render the run route ledger, never a round-local diff plane', () => {
  it('in-round status split + round facts ride host notes; route-ledger.jsonl appended; no observations file', async () => {
    const seen: string[][] = []
    const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 }
    const call = { command: 'kovo-run', stdin: "await kovo.http('admin', '/api/items/1')" }
    const llm: SwarmLlmPort = {
      model: 'mock',
      contextWindow: 200_000,
      calls: () => seen.length,
      spendUsd: () => 0,
      async complete(req) {
        seen.push(req.messages.map(m => JSON.stringify(m)))
        const first = seen.length === 1
        const toolCalls = first
          ? [
              {
                id: 'c0',
                type: 'function' as const,
                function: { name: 'bash', arguments: JSON.stringify(call) },
              },
            ]
          : []
        return {
          text: first ? 'probe' : 'done',
          toolCalls,
          finishReason: first ? 'tool_calls' : 'stop',
          usage,
          model: 'mock',
        }
      },
    }
    const counters = new Map<string, number>()
    const counter = (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d)
    const explore: ExploreScriptOutcome = {
      ok: true,
      exitCode: 0,
      consoleLines: [],
      notes: [],
      browserExchanges: 0,
      autoSettle: NO_AUTO_SETTLE,
      exchanges: [
        ex('admin', 'GET', '/api/items/1', 200),
        ex('member', 'GET', '/api/items/1', 403),
      ],
    }
    const rt = { ...runtime(explore, counter), llm }
    const scratchDir = join(fresh(), 'w1')
    await runMinimalCodingWorker({
      role: { kind: 'child', mode: 'verify', brief: '' } as const,
      rt,
      llm,
      board: new SwarmBoard(() => {}),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      scratchDir,
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
    })
    const exploreOut = (JSON.parse(seen[1]!.at(-1)!) as { content: string }).content
    assert.ok(
      exploreOut.includes(
        '  host.route_ledger: GET /api/items/:id: status split (admin 200 root:r1, member 403 root:r1)',
      ),
      exploreOut,
    )
    assert.ok(
      exploreOut.includes('  host.round_facts: [r1 facts] personas=admin,member · role_tags=admin'),
      exploreOut,
    )
    assert.ok(!exploreOut.includes('[diff]'), exploreOut)
    assert.equal(existsSync(join(scratchDir, 'route-observations.jsonl')), false)
    const ledgerLines = readFileSync(join(scratchDir, 'shared', ROUTE_LEDGER_FILE), 'utf8')
      .trimEnd()
      .split('\n')
    assert.equal(ledgerLines.length, 2)
    assert.equal(counters.get('route_ledger.cross_round_diff'), 1)
    assert.equal(counters.get('coding_swarm.activity.route_observations_written'), undefined)
  })
})

describe('(b) method-exact post-verdict signal retirement', () => {
  const hit = [{ source: 'round_mint' as const, persona: 'admin', offset: 0, snippet: '' }]
  const signalled = (): WorkerActivity => {
    const a = new WorkerActivity()
    a.noteRoundSignals('r1', [{ method: 'PATCH', path: '/api/items/7', foreignCanaryHits: hit }])
    return a
  }
  const notApplicable = {
    confirmed: false,
    oracle: 'intra_tenant_rbac',
    round: 1,
    reasonCode: 'not_applicable',
  } as const

  it('an attempt, a setup gap, an unkeyed prove or a GET verdict on the PATCH path never retires it', () => {
    const a = signalled()
    a.noteProveAttempt()
    assert.deepEqual(a.unprovedDiffRoutes(), ['PATCH /api/items/:id'])
    const gap = {
      confirmed: false,
      oracle: 'intra_tenant_rbac',
      round: 1,
      errorClass: 'script_error',
    } as const
    a.noteProveOutcome({ oracle: 'intra_tenant_rbac', opId: 'PATCH /api/items/9' }, gap)
    a.noteProveOutcome({ oracle: 'intra_tenant_rbac' }, notApplicable)
    a.noteProveOutcome({ oracle: 'intra_tenant_rbac', opId: 'GET /api/items/9' }, notApplicable)
    assert.deepEqual(a.unprovedDiffRoutes(), ['PATCH /api/items/:id'])
  })

  it('a settled same-method verdict retires it; a confirmed auto-matrix GET retires only GET', () => {
    const a = signalled()
    a.noteRoundSignals('r2', [{ method: 'GET', path: '/api/items/3', foreignCanaryHits: hit }])
    a.noteAutoMatrixProof({
      endpoint: `GET ${TARGET}/api/items/{id}`,
      owner: 'admin',
      pathTemplate: '/api/items/{id}',
      verdict: { kind: 'confirmed', oracle: 'tenancy_canary', receiptId: 'rcpt-1' },
    })
    assert.deepEqual(a.unprovedDiffRoutes(), ['PATCH /api/items/:id'])
    a.noteProveOutcome({ oracle: 'intra_tenant_rbac', opId: 'patch /api/items/9' }, notApplicable)
    assert.deepEqual(a.unprovedDiffRoutes(), [])
  })
})

describe('(c) worker-tail last_reject through the runtime observer', () => {
  it('renders the latest non-settling disposition and clears it on a confirm', async () => {
    const a = new WorkerActivity()
    const verdicts = [
      {
        confirmed: false,
        oracle: 'intra_tenant_rbac',
        round: 1 as const,
        errorClass: 'script_error' as const,
      },
      { confirmed: true, oracle: 'intra_tenant_rbac', round: 2 as const, receiptId: 'rcpt-2' },
    ]
    const explore: ExploreScriptOutcome = {
      ok: true,
      exitCode: 0,
      consoleLines: [],
      notes: [],
      browserExchanges: 0,
      autoSettle: NO_AUTO_SETTLE,
      exchanges: [],
    }
    const base = runtime(explore, () => {})
    const rt = observeWorkerRuntime(
      { ...base, kernel: { ...base.kernel, runProofScript: async () => verdicts.shift()! } },
      a,
      () => {},
    )
    const input = { oracle: 'intra_tenant_rbac', script: '', opId: 'PATCH /api/items/4' }
    await rt.kernel.runProofScript(input)
    assert.match(
      a.progressFacts(),
      / · last_reject setup_gap PATCH \/api\/items\/:id intra_tenant_rbac \(script_error\)$/,
    )
    await rt.kernel.runProofScript(input)
    assert.doesNotMatch(a.progressFacts(), /last_reject/)
    assert.equal(a.proveCalls, 2)
  })
})
