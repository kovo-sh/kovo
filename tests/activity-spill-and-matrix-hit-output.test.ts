/**
 * Explore-round worker facts (`<5s`, `$0`, real `runMinimalCodingWorker` over a scripted kernel):
 *
 *   1. no per-worker `/kovo-scratch/route-observations.jsonl` is written (the run-shared route ledger
 *      `/kovo-shared/route-ledger.jsonl` is the one raw route plane);
 *   2. the round's own output carries the structural wire facts (`foreignCanaryHits`, `redirectCanaryOrigin`) on
 *      their exchanges; the per-turn `[host progress]` line repeats no per-worker signal tail;
 *   3. a returned value shaped like a leak-cell list is script data only: it renders no `[matrix-hit]` line and no
 *      one-cell replay command.
 */
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderExploreOutput } from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type {
  SwarmLlmPort,
  SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://app.test'
const dirs: string[] = []
const fresh = (): string => {
  const d = mkdtempSync(join(tmpdir(), 'kovo-activity-spill-'))
  dirs.push(d)
  return d
}
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

const ex = (
  exchangeId: string,
  persona: string,
  path: string,
  status: number,
  bytes: number,
  extra: Partial<ExploreScriptExchange> = {},
): ExploreScriptExchange => ({
  exchangeId,
  persona,
  method: 'GET',
  path,
  status,
  bytes,
  preview: '{}',
  bodyDigest: `sha256:${exchangeId}`,
  universe: { kind: 'canonical' as const },
  foreignCanaryHits: [],
  ...extra,
})

const canaryHit = (owner: string) => [
  {
    relation: 'foreign_canary' as const,
    carrier: 'body' as const,
    source: 'round_mint' as const,
    persona: owner,
    offset: 3,
    snippet: '[victimCanary]',
  },
]

const leakCell = (persona: string, rowId: string, probeExchangeId: string) => ({
  persona,
  rowId,
  status: 'leaked',
  probeStatus: 200,
  markerLeaked: true,
  probeExchangeId,
})

/** One explore round: an owner setup, a leaked probe (foreign canary), a byte-noise pair and a redirect canary. */
const EXPLORE: ExploreScriptOutcome = {
  ok: true,
  exitCode: 0,
  consoleLines: [],
  notes: [],
  browserExchanges: 0,
  exchanges: [
    ex('gx-1', 'a', '/api/items', 201, 30),
    ex('gx-2', 'b', '/api/items/7', 200, 40, { foreignCanaryHits: canaryHit('a') }),
    ex('gx-3', 'a', '/api/feed?page=1', 200, 10),
    ex('gx-4', 'a', '/api/feed?page=2', 200, 99),
    ex('gx-5', 'b', '/go?next=x', 302, 0, {
      redirectCanaryOrigin: 'https://kovo-redirect.invalid',
    }),
  ],
  // The script returned leak-cell-shaped data: script data, never a host-bound replay handle.
  returnValue: {
    m: {
      mode: 'read',
      admitted: true,
      cells: [leakCell('b', 'disposable', 'gx-2'), leakCell('c', 'disposable', 'gx-404')],
    },
  },
}

describe('worker explore round: route-observation spill, structural facts, no script-data replay line', () => {
  it('spills no route observations, renders structural facts inline and no returned cell', async () => {
    const scripted: SwarmLlmResponse['toolCalls'] = [
      { command: 'kovo-run', stdin: "return { m: await user.fetch('/api/items/7') }" },
    ].map((args, i) => ({
      id: `c${i}`,
      type: 'function' as const,
      function: { name: 'bash', arguments: JSON.stringify(args) },
    }))
    const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 }
    const seen: string[][] = []
    const llm = endsByTask({
      model: 'mock',
      contextWindow: 200_000,
      calls: () => seen.length,
      spendUsd: () => 0,
      async complete(req) {
        seen.push(req.messages.map(m => JSON.stringify(m)))
        // Turn 1 explores; turn 2 finishes.
        const calls = seen.length === 1 ? scripted : []
        const finishReason = calls.length > 0 ? 'tool_calls' : 'stop'
        return {
          text: calls.length > 0 ? 'probe' : 'done',
          toolCalls: calls,
          finishReason,
          usage,
          model: 'mock',
        }
      },
    })
    const counters = new Map<string, number>()
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      allowedOrigins: [TARGET],
      llm,
      personas: [
        { id: 'a', authenticated: true, tenant: 't1', role: null },
        { id: 'b', authenticated: true, tenant: 't2', role: null },
      ],
      broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
      kernel: {
        drainProofs: noOpenRounds,
        observedForkBootMs: noForkBoot,
        queryRbacPremise: unwiredPremiseQuery,
        postSourceLead: () => {},
        listOracles: () => ['tenancy_canary'],
        runProofScript: async i => ({ confirmed: false, oracle: i.oracle, round: 1 as const }),
        runExploreScript: async () => EXPLORE,
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      repo: sourceRepoPort(),
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
        spendUsd: () => 0,
        mainPartMoney: () => moneyLeft(50, 0),
        elapsedSec: () => 1,
      },
      surface: { read: () => null },
    }
    const scratchDir = join(fresh(), 'w1')
    await runMinimalCodingWorker({
      role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
      rt,
      llm,
      board: new SwarmBoard(),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: 's-w1',
      ...hostOnlySession(scratchDir),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
      runway: { kind: 'bounded', budgetUsd: 50, deadlineMs: () => null },
    })

    // 1. No per-worker route-observations plane: the run-shared route ledger is the one raw route plane.
    assert.equal(existsSync(join(scratchDir, 'route-observations.jsonl')), false)
    assert.equal(counters.get('coding_swarm.activity.route_observations_written'), undefined)

    // 2. The round output carries the structural wire facts inline; the [host progress] line has no signal tail.
    const turn2 = seen[1]!.join('\n')
    assert.match(turn2, /foreign-canary-hit: persona=a/)
    assert.match(
      turn2,
      /redirect_canary_origin_matched\] Location -> https:\/\/kovo-redirect\.invalid/,
    )
    assert.doesNotMatch(turn2, /unproved_signals/)

    // 3. A returned leak-cell-shaped value is script data: no [matrix-hit] line, no one-cell replay command.
    const exploreOut = (JSON.parse(seen[1]!.at(-2)!) as { content: string }).content
    assert.doesNotMatch(exploreOut, /\[matrix-hit\]|--cell\b/)
    assert.equal(counters.get('coding_swarm.explore.matrix_hit'), undefined)
  })
})

describe('explore output of a returned leak-cell list', () => {
  const plane = { hostDir: join(fresh(), 'shared'), mountedAt: '/kovo-shared' }

  it('renders no [matrix-hit] line and no matrixHits key, text or --json', () => {
    const out: ExploreScriptOutcome = {
      ...EXPLORE,
      exchanges: [ex('gx-9', 'b', '/api/docs/1', 200, 5)],
      returnValue: { cells: [leakCell('b', 'id=1', 'gx-9')] },
    }
    assert.doesNotMatch(renderExploreOutput('r4', out, plane, false), /\[matrix-hit\]/)
    const doc = JSON.parse(renderExploreOutput('r4', out, plane, true)) as object
    assert.equal('matrixHits' in doc, false)
  })
})
