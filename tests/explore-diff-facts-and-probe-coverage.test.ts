/**
 * Explore-round `[differential facts]` footer, the `kovo-run --prove --from r<N>` `kovo.state` replay, and the
 * run-shared `/kovo-shared/probe-coverage.jsonl` plane (deduplicated, secret-free, mode 0644 under umask 0077).
 */
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
  ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { renderExploreDifferentialFacts } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import {
  appendProbeCoverage,
  PROBE_COVERAGE_FILE,
  renderSharedPlaneFacts,
} from '../src/server/engine/coding-swarm/shared-plane-surface.ts'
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
  const d = mkdtempSync(join(tmpdir(), 'kovo-explore-diff-'))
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
  bytes: number,
  preview = '',
): ExploreScriptExchange => ({
  exchangeId: `ex-${++seq}`,
  persona,
  method,
  path,
  status,
  bytes,
  preview,
})

describe('explore [diff] footer: pure arithmetic over one round', () => {
  it('fires on a same-path 200 vs 500 flip and a single-persona 2xx write', () => {
    const line = renderExploreDifferentialFacts(
      [
        ex('principal_a', 'POST', '/api/items/filter', 200, 1204),
        ex('principal_b', 'POST', '/api/items/filter?x=1', 500, 114),
        ex('principal_a', 'PUT', '/api/teams/1/preferences', 200, 40),
      ],
      2,
    )
    assert.equal(
      line,
      '[diff] POST /api/items/filter: 200(1204B) vs 500(114B); ' +
        'single-persona 2xx write: PUT /api/teams/:id/preferences (principal_a only)',
    )
  })

  it('reports 2xx JSON array-count deltas across variants (byte deltas when a preview is not one array)', () => {
    const counts = renderExploreDifferentialFacts(
      [
        ex('a', 'GET', '/api/items', 200, 30, '[1,2,3]'),
        ex('b', 'GET', '/api/items', 200, 2, '[]'),
      ],
      2,
    )
    assert.equal(counts, '[diff] GET /api/items: 2xx [3] vs [0]')
    const lengths = renderExploreDifferentialFacts(
      [ex('a', 'GET', '/api/me', 200, 90, '{"id":1}'), ex('b', 'GET', '/api/me', 200, 12, '{}')],
      2,
    )
    assert.equal(lengths, '[diff] GET /api/me: 2xx 90B vs 12B')
  })

  it('stays silent on uniform 200 reads, on cross-persona writes, and with one configured persona', () => {
    const uniform = [ex('a', 'GET', '/api/x', 200, 10), ex('b', 'GET', '/api/x', 200, 10)]
    assert.equal(renderExploreDifferentialFacts(uniform, 2), undefined)
    const shared = [ex('a', 'PUT', '/api/x/1', 200, 5), ex('b', 'PUT', '/api/x/1', 200, 5)]
    assert.equal(renderExploreDifferentialFacts(shared, 2), undefined)
    assert.equal(renderExploreDifferentialFacts([ex('a', 'PUT', '/api/x/1', 200, 5)], 1), undefined)
  })
})

describe('/kovo-shared/probe-coverage.jsonl', () => {
  it('appends deduplicated secret-free lines at mode 0644 even under umask 0077', () => {
    const hostDir = join(fresh(), 'shared')
    const plane = { hostDir, mountedAt: '/kovo-shared' }
    const rec = { method: 'GET', pathTemplate: '/api/items/:id', persona: 'a', statusBucket: '2xx' }
    const prev = process.umask(0o077)
    try {
      assert.deepEqual(appendProbeCoverage(plane, [rec, rec]), { appended: 1, dropped: 0 })
      const more = [rec, { ...rec, statusBucket: '4xx' }]
      assert.deepEqual(appendProbeCoverage(plane, more), { appended: 1, dropped: 0 })
    } finally {
      process.umask(prev)
    }
    const file = join(hostDir, PROBE_COVERAGE_FILE)
    assert.equal(statSync(file).mode & 0o777, 0o644)
    const lines = readFileSync(file, 'utf8').trimEnd().split('\n')
    assert.deepEqual(
      lines.map(l => JSON.parse(l) as unknown),
      [rec, { ...rec, statusBucket: '4xx' }],
    )
    assert.ok(renderSharedPlaneFacts(plane).includes(`/kovo-shared — ${PROBE_COVERAGE_FILE}`))
  })
})

describe('worker kovo-run wiring: [diff] footer, coverage plane, --from kovo.state replay', () => {
  it('appends the footer + coverage and replays a kovo.state explore script via --from', async () => {
    const scripted: SwarmLlmResponse['toolCalls'] = [
      { command: 'kovo-run', stdin: "kovo.state.set('k', 1)\nawait kovo.get('a', '/')" },
      { command: 'kovo-run --prove bola --from r1' },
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
        const first = seen.length === 1
        return {
          text: first ? 'probe' : 'done',
          toolCalls: first ? scripted : [],
          finishReason: first ? 'tool_calls' : 'stop',
          usage,
          model: 'mock',
        }
      },
    }
    const counters = new Map<string, number>()
    const proofs: ProofScriptInput[] = []
    const explore: ExploreScriptOutcome = {
      ok: true,
      exitCode: 0,
      consoleLines: [],
      notes: [],
      browserExchanges: 0,
      exchanges: [
        ex('a', 'GET', '/api/items/7?token=s3cr3t', 200, 20),
        ex('b', 'GET', '/api/items/8', 500, 9),
        ex('a', 'GET', '/api/items/7', 200, 20),
      ],
    }
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      allowedOrigins: [TARGET],
      llm,
      personas: [
        { id: 'a', authenticated: true, tenant: null, role: null },
        { id: 'b', authenticated: true, tenant: null, role: null },
      ],
      broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
      kernel: {
        postSourceLead: () => {}, // no durable run board in this harness
        prove: async i => ({
          confirmed: false,
          oracle: i.oracle,
          reasonCode: 'insufficient_evidence',
        }),
        listOracles: () => ['bola'],
        runProofScript: async i => {
          proofs.push(i)
          return { confirmed: false, oracle: i.oracle, round: 1 as const }
        },
        runExploreScript: async () => explore,
      },
      vault: { listTemplates: () => [], roleDenialCount: () => 0 },
      browser: { navigate: async () => ({ status: 200 }) },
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
    })
    const [exploreOut, proveOut] = seen[1]!
      .slice(-2)
      .map(m => (JSON.parse(m) as { content: string }).content)
    assert.ok(
      exploreOut!.includes('\n[diff] GET /api/items/:id: 200(20B) vs 500(9B)\nartifacts: '),
      exploreOut,
    )
    assert.ok(!proveOut!.startsWith('exit=2'), proveOut)
    // The proof reads the host's frozen explore-state snapshot, so a kovo.state script replays verbatim.
    assert.equal(proofs.length, 1, 'the --from replay reached the proof round')
    assert.equal(proofs[0]!.script, "kovo.state.set('k', 1)\nawait kovo.get('a', '/')")
    assert.deepEqual(proofs[0]!.stateSnapshot, {})
    assert.equal(counters.get('coding_swarm.explore.delta_surfaced'), 1)
    assert.equal(counters.get('coding_swarm_minimal.kovo_run.from_state_unsupported'), undefined)
    assert.equal(counters.get('coding_swarm.probe_coverage.appended'), 2)
    const coverage = readFileSync(join(scratchDir, 'shared', PROBE_COVERAGE_FILE), 'utf8')
    assert.ok(!coverage.includes('s3cr3t'), 'query strings never reach the plane')
    assert.deepEqual(
      coverage
        .trimEnd()
        .split('\n')
        .map(l => JSON.parse(l) as unknown),
      [
        { method: 'GET', pathTemplate: '/api/items/:id', persona: 'a', statusBucket: '2xx' },
        { method: 'GET', pathTemplate: '/api/items/:id', persona: 'b', statusBucket: '5xx' },
      ],
    )
  })
})
