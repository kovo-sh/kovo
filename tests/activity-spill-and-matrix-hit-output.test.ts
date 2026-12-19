/**
 * Explore-round worker facts (`<5s`, `$0`, real `runMinimalCodingWorker` over a scripted kernel):
 *
 *   1. no per-worker `/kovo-scratch/route-observations.jsonl` is written (the run-shared route ledger
 *      `/kovo-shared/route-ledger.jsonl` is the one raw route plane);
 *   2. the per-turn `[host progress]` tail carries ONLY structural unproved wire signals (`foreignCanaryHits`,
 *      `redirectCanaryOrigin`) tagged with their round `r<N>`, never a 2xx byte-length delta or a status flip;
 *   3. a returned `kovo.matrix` leak cell bound to a host-recorded probe exchange of the same persona renders one
 *      `[matrix-hit] ... --from r<N> --cell <persona>@<rowId>` copy-paste line (an unbound / forged cell never does),
 *      and the pasted `--cell` reaches `ProofScriptInput.matrixCell`.
 */
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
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
  ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  exploreMatrixHitsOf,
  renderExploreOutput,
} from '../src/server/engine/coding-swarm/kovo-run-explore-output.ts'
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
  foreignCanaryHits: [],
  ...extra,
})

const canaryHit = (owner: string) => [
  { source: 'round_mint' as const, persona: owner, offset: 3, snippet: '[victimCanary]' },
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
  autoSettle: NO_AUTO_SETTLE,
  exchanges: [
    ex('gx-1', 'a', '/api/items', 201, 30),
    ex('gx-2', 'b', '/api/items/7', 200, 40, { foreignCanaryHits: canaryHit('a') }),
    ex('gx-3', 'a', '/api/feed?page=1', 200, 10),
    ex('gx-4', 'a', '/api/feed?page=2', 200, 99),
    ex('gx-5', 'b', '/go?next=x', 302, 0, {
      redirectCanaryOrigin: 'https://kovo-redirect.invalid',
    }),
  ],
  // The script returned its matrix result: one host-bound leak, one forged cell (no such probe exchange).
  returnValue: {
    m: {
      mode: 'read',
      admitted: true,
      cells: [leakCell('b', 'disposable', 'gx-2'), leakCell('c', 'disposable', 'gx-404')],
    },
  },
}

describe('worker explore round: route-observation spill, structural tail, [matrix-hit] -> --cell', () => {
  it('spills raw route observations, tails only structural signals and replays the matrix hit cell', async () => {
    const hitLine =
      '[matrix-hit] b@disposable leaked probe #2=gx-2 -> ' +
      'kovo-run --prove tenancy_canary --mode read --from r1 --cell b@disposable'
    const scripted: SwarmLlmResponse['toolCalls'] = [
      { command: 'kovo-run', stdin: "return { m: await kovo.matrix({ mode: 'read' }) }" },
    ].map((args, i) => ({
      id: `c${i}`,
      type: 'function' as const,
      function: { name: 'bash', arguments: JSON.stringify(args) },
    }))
    const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 }
    const seen: string[][] = []
    const llm: SwarmLlmPort = {
      model: 'mock',
      contextWindow: 200_000,
      calls: () => seen.length,
      spendUsd: () => 0,
      async complete(req) {
        seen.push(req.messages.map(m => JSON.stringify(m)))
        // Turn 2 pastes the rendered `[matrix-hit]` command verbatim; turn 3 finishes.
        const command = seen.length === 2 ? hitLine.slice(hitLine.indexOf('kovo-run')) : undefined
        const calls =
          seen.length === 1
            ? scripted
            : command !== undefined
              ? [
                  {
                    id: 'p',
                    type: 'function' as const,
                    function: { name: 'bash', arguments: JSON.stringify({ command }) },
                  },
                ]
              : []
        const finishReason = calls.length > 0 ? 'tool_calls' : 'stop'
        return {
          text: calls.length > 0 ? 'probe' : 'done',
          toolCalls: calls,
          finishReason,
          usage,
          model: 'mock',
        }
      },
    }
    const counters = new Map<string, number>()
    const proofs: ProofScriptInput[] = []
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
        queryRbacPremise: unwiredPremiseQuery,
        postSourceLead: () => {},
        prove: async i => ({
          confirmed: false,
          oracle: i.oracle,
          reasonCode: 'insufficient_evidence',
        }),
        listOracles: () => ['tenancy_canary'],
        runProofScript: async i => {
          proofs.push(i)
          return { confirmed: false, oracle: i.oracle, round: 1 as const }
        },
        runExploreScript: async () => EXPLORE,
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      repo: null,
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
        spendUsd: () => 0,
        elapsedSec: () => 1,
      },
      surface: { read: () => null },
    }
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
      budgetUsd: 50,
    })

    // 1. No per-worker route-observations plane: the run-shared route ledger is the one raw route plane.
    assert.equal(existsSync(join(scratchDir, 'route-observations.jsonl')), false)
    assert.equal(counters.get('coding_swarm.activity.route_observations_written'), undefined)

    // 2. The turn-2 [host progress] tail: structural signals with their round id; the byte-noise feed is absent.
    const turn2 = seen[1]!.join('\n')
    assert.match(
      turn2,
      /unproved_signals \[r1 GET \/api\/items\/:id foreign_canary\(a\); r1 GET \/go redirect_canary\(https:\/\/kovo-redirect\.invalid\)\]/,
    )
    assert.doesNotMatch(turn2, /unproved_signals \[[^\]]*\/api\/feed/)

    // 3. [matrix-hit]: only the host-bound cell renders; the forged one is counted unbound.
    const exploreOut = (JSON.parse(seen[1]!.at(-2)!) as { content: string }).content
    assert.ok(exploreOut.includes(`\n${hitLine}\n`), exploreOut)
    assert.ok(
      !exploreOut.includes('c@disposable'),
      'a cell with no recorded probe exchange never renders',
    )
    assert.equal(counters.get('coding_swarm.explore.matrix_hit'), 1)
    assert.equal(counters.get('coding_swarm.explore.matrix_hit_unbound'), 1)

    // The pasted command narrows the proof to that ONE cell.
    assert.equal(proofs.length, 1)
    assert.equal(proofs[0]!.oracle, 'tenancy_canary')
    assert.equal(proofs[0]!.mode, 'read')
    assert.deepEqual(proofs[0]!.matrixCell, { persona: 'b', rowId: 'disposable' })
  })
})

describe('[matrix-hit] rendering', () => {
  const plane = { hostDir: join(fresh(), 'shared'), mountedAt: '/kovo-shared' }

  it('binds the probe persona, quotes a shell-unsafe row id and mirrors hits into --json', () => {
    const out: ExploreScriptOutcome = {
      ...EXPLORE,
      exchanges: [ex('gx-9', 'b', '/api/docs/1', 200, 5)],
      returnValue: [
        { cells: [{ ...leakCell('b', "name=o'k b", 'gx-9'), status: 'leaked_same_tenant_peer' }] },
        // Right exchange id, wrong persona: never bound.
        { cells: [leakCell('a', 'id=1', 'gx-9')] },
        // Not a leak status: ignored (neither a hit nor unbound).
        { cells: [{ ...leakCell('b', 'id=2', 'gx-9'), status: 'denied' }] },
      ],
    }
    const matrix = exploreMatrixHitsOf(out)
    assert.equal(matrix.hits.length, 1)
    assert.equal(matrix.unbound, 1)
    const text = renderExploreOutput('r4', out, plane, false, matrix, { kind: 'none' })
    assert.ok(
      text.includes(
        "[matrix-hit] b@name=o'k b leaked_same_tenant_peer probe #1=gx-9 -> " +
          "kovo-run --prove tenancy_canary --mode read --from r4 --cell 'b@name=o'\\''k b'",
      ),
      text,
    )
    const doc = JSON.parse(
      renderExploreOutput('r4', out, plane, true, matrix, { kind: 'none' }),
    ) as {
      matrixHits: { persona: string; rowId: string; prove: string }[]
    }
    assert.deepEqual(
      doc.matrixHits.map(h => [h.persona, h.rowId]),
      [['b', "name=o'k b"]],
    )
    assert.match(doc.matrixHits[0]!.prove, /--from r4 --cell 'b@name=/)
  })

  it('no matrix result: no [matrix-hit] line and no matrixHits key', () => {
    const out: ExploreScriptOutcome = { ...EXPLORE, returnValue: { ok: 1 } }
    const matrix = exploreMatrixHitsOf(out)
    assert.deepEqual(matrix, { hits: [], unbound: 0 })
    assert.ok(
      !renderExploreOutput('r1', out, plane, false, matrix, { kind: 'none' }).includes(
        '[matrix-hit]',
      ),
    )
    const doc = JSON.parse(
      renderExploreOutput('r1', out, plane, true, matrix, { kind: 'none' }),
    ) as object
    assert.equal('matrixHits' in doc, false)
  })
})
