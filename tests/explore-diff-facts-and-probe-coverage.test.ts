/**
 * The worker's explore round renders no round-local `[diff]` footer (run-wide differentials ride the route ledger's
 * host notes: `worker-route-ledger-render-cutover.test.ts`), the `kovo-run --prove --from r<N>` `kovo.state` replay, and the
 * retired `/kovo-shared/probe-coverage.jsonl` plane: an explore round writes no per-round probe-coverage doc (the route
 * ledger is the run-wide differential record).
 */
import { NO_AUTO_SETTLE } from '../src/server/core/ports/explore-auto-settle.ts'
import { unwiredPremiseQuery } from './helpers/kernel-port-test-factory.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import type {
  ExploreScriptExchange,
  ExploreScriptOutcome,
  ProofScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  OBSERVED_SURFACE_FILE,
  observedSurfaceLines,
  publishObservedSurface,
  type ObservedSurfaceLine,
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
  bodyDigest: 'sha256:0',
  foreignCanaryHits: [],
})

describe('/kovo-shared/observed-surface.jsonl: the closed 3-arm ObservedSurfaceLine', () => {
  const wire = { method: 'POST', pathTemplate: '/graphql', opId: 'gql:query:items' }
  const projected = {
    method: 'GET',
    pathTemplate: '/api/items/:id',
    sources: ['captured' as const],
  }
  const denial = {
    method: 'DELETE',
    path: '/api/items/7',
    allowedPersona: 'a',
    deniedPersona: 'b',
    deniedStatus: 403,
  }
  const lines = observedSurfaceLines({
    vault: { listTemplates: () => [wire], listConcreteGets: () => [] },
    surface: {
      read: () => ({
        templates: [projected],
        roleDenials: [denial],
        priorityHints: { variantLeads: [] },
        repoTree: null,
      }),
    },
  } as never)

  /** The arm-specific field each line exposes once `record.source` narrows it (exhaustive over the union). */
  const armKey = (l: ObservedSurfaceLine): string => {
    switch (l.record.source) {
      case 'wire':
        return `wire ${l.record.method} ${l.record.pathTemplate}`
      case 'surface':
        return `surface ${l.record.pathTemplate} ${l.record.sources.join(',')}`
      case 'role_denial':
        return `role_denial ${l.record.path} ${l.record.deniedPersona}:${l.record.deniedStatus}`
      default:
        return l.record satisfies never
    }
  }

  it('emits one raw line per host fact in wire -> surface -> role_denial order with per-arm protocol detection', () => {
    assert.deepEqual(lines, [
      { protocol: 'graphql', record: { source: 'wire', ...wire } },
      { protocol: 'rest', record: { source: 'surface', ...projected } },
      { protocol: 'rest', record: { source: 'role_denial', ...denial } },
    ])
    assert.deepEqual(lines.map(armKey), [
      'wire POST /graphql',
      'surface /api/items/:id captured',
      'role_denial /api/items/7 b:403',
    ])
  })

  it('publishes every arm as one flat {protocol, source, ...fact} JSON line at mode 0644', () => {
    const hostDir = join(fresh(), 'shared')
    const plane = { hostDir, mountedAt: '/kovo-shared' }
    assert.equal(publishObservedSurface(plane, lines), `/kovo-shared/${OBSERVED_SURFACE_FILE}`)
    const file = join(hostDir, OBSERVED_SURFACE_FILE)
    assert.equal(statSync(file).mode & 0o777, 0o644)
    assert.deepEqual(
      readFileSync(file, 'utf8')
        .trimEnd()
        .split('\n')
        .map(l => JSON.parse(l) as unknown),
      [
        { protocol: 'graphql', source: 'wire', ...wire },
        { protocol: 'rest', source: 'surface', ...projected },
        { protocol: 'rest', source: 'role_denial', ...denial },
      ],
    )
  })

  it('an empty runtime surface yields no lines', () => {
    const none = observedSurfaceLines({
      vault: { listTemplates: () => [], listConcreteGets: () => [] },
      surface: { read: () => null },
    } as never)
    assert.deepEqual(none, [])
  })
})

describe('worker kovo-run wiring: no round-local [diff], coverage plane, --from kovo.state replay', () => {
  it('renders no [diff] footer, appends coverage and replays a kovo.state explore script via --from', async () => {
    const scripted: SwarmLlmResponse['toolCalls'] = [
      { command: 'kovo-run', stdin: "kovo.state.set('k', 1)\nawait kovo.http('a', '/')" },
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
      autoSettle: NO_AUTO_SETTLE,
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
        queryRbacPremise: unwiredPremiseQuery,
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
    })
    const [exploreOut, proveOut] = seen[1]!
      .slice(-2)
      .map(m => (JSON.parse(m) as { content: string }).content)
    assert.ok(!exploreOut!.includes('[diff]'), exploreOut)
    assert.ok(exploreOut!.includes('\nartifacts: '), exploreOut)
    assert.ok(!proveOut!.startsWith('exit=2'), proveOut)
    // The proof reads the host's frozen explore-state snapshot, so a kovo.state script replays verbatim.
    assert.equal(proofs.length, 1, 'the --from replay reached the proof round')
    assert.equal(proofs[0]!.script, "kovo.state.set('k', 1)\nawait kovo.http('a', '/')")
    assert.deepEqual(proofs[0]!.stateSnapshot, {})
    assert.equal(counters.get('coding_swarm.explore.delta_surfaced'), undefined)
    assert.equal(counters.get('coding_swarm_minimal.kovo_run.from_state_unsupported'), undefined)
    // The retired probe-coverage plane: no O(N^2) re-read + rewrite doc, no counter.
    assert.equal(counters.get('coding_swarm.probe_coverage.appended'), undefined)
    assert.ok(!existsSync(join(scratchDir, 'shared', 'probe-coverage.jsonl')))
  })
})
