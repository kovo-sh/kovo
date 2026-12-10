/**
 * R12 hop-3 hollow-seam guards (Rung-1, <5s):
 *   (a) the hosted coverage port (`createRuntimeCoverageBinding`) accepts a model route-family ranking via
 *       `setFamilyPriorityRanks`, and the claim order follows it over the structural demotion;
 *   (b) an armed arena cell hands the engine its real abort signal and absolute deadline (`engineStop`), so adaptive
 *       lane ramping and `[host progress]` see the cell's wall clock instead of `/none`;
 *   (c) executed workspace shell commands (source reads) count toward `explores_since_prove` in the append-only
 *       `[host progress]` line, without rewriting any prior message.
 */
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, test } from 'node:test'

import { createArenaRaceStop } from '../scripts/lib/arena-graceful-stop.ts'
import { createSeamScanRuntime } from './helpers/seam-scan-runtime.ts'
import { extractRouteFamily } from '../src/server/core/coverage/obligation-priority.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { createRuntimeCoverageBinding } from '../src/server/engine/runtime-coverage-binding.ts'
import type { HostFactLog } from '../src/server/host-fact-log.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const ORIGIN = 'http://app.test'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const fresh = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

// ---- (a) model route-family ranks reach the hosted claim order ----------------------------------------------------

const rec = (method: string, path: string, guardChain: string[]) => ({
  opKey: `http:${method} ${path}`,
  method,
  pathTemplate: path,
  sourceFile: `app${path.replaceAll(':', '_')}.ts`,
  guardChain,
})
const MANAGEMENT = '/api/v1/management/responses'
const ROUTE_IR = [
  rec('GET', '/api/v1/client/:environmentId/environment', []),
  rec('POST', '/api/v1/client/:environmentId/displays', []),
  rec('GET', MANAGEMENT, ['apiKey']),
  rec('DELETE', `${MANAGEMENT}/:responseId`, ['apiKey']),
]

/** The floor's host-recorded probe on the authenticated family. */
const FLOOR_TOUCH = {
  url: `${ORIGIN}${MANAGEMENT}`,
  origin: ORIGIN,
  method: 'GET',
  requestHeaders: {},
  rawRequestBody: null,
  actor: 'alice',
}

function seededBinding() {
  const dir = fresh('triage-seam-surface-')
  writeFileSync(join(dir, 'route-ir.json'), JSON.stringify({ records: ROUTE_IR }))
  writeFileSync(join(dir, 'sink-hypotheses.json'), JSON.stringify({ hypotheses: [] }))
  const binding = createRuntimeCoverageBinding({
    origin: ORIGIN,
    personas: [
      { id: 'alice', authenticated: true },
      { id: 'anonymous', authenticated: false },
    ],
    whiteBox: true,
    factLog: {
      getExchange: () => FLOOR_TOUCH,
      orderedExchanges: () => [],
    } as unknown as HostFactLog,
    bump: () => {},
  })
  binding.seedFromProjection({ dir, routeIr: {}, sourceModules: null }, { templates: [] })
  // The deterministic floor already spent one rejected attempt on the authenticated family (structural demotion).
  const rejected = {
    confirmed: false,
    oracle: 'intra_tenant_rbac',
    round: 1 as const,
    reasonCode: 'no_diff',
  }
  binding.observeProofScript(rejected, 'floor-1')
  after(() => binding.dispose())
  return binding
}

const claimedFamily = (binding: ReturnType<typeof seededBinding>, workerId: string) => {
  const item = binding.port.claimNextObligation(workerId)
  assert.ok(item?.kind === 'obligation', 'a claimable route obligation')
  return extractRouteFamily(item.obligation.pathTemplate, undefined)
}

describe('hosted coverage port accepts a model route-family ranking', () => {
  test('setFamilyPriorityRanks is wired and the ranked authenticated family is claimed first', () => {
    const baseline = seededBinding()
    assert.notEqual(
      claimedFamily(baseline, 'w0'),
      MANAGEMENT,
      'the floor touch demotes it structurally',
    )

    const binding = seededBinding()
    binding.port.setFamilyPriorityRanks(new Map([[MANAGEMENT, 0]]))
    assert.equal(claimedFamily(binding, 'w1'), MANAGEMENT)
  })
})

// ---- (b) arena cell deadline + signal reach engine.run ------------------------------------------------------------

describe('arena cell threads its stop into the engine config', () => {
  test('--timeout-sec 180 arms a finite absolute deadline and the live cell signal', async t => {
    const rt = await createSeamScanRuntime({ target: 'http://127.0.0.1:1' })
    t.after(() => rt.dispose())
    const race = createArenaRaceStop(new EventEmitter())
    t.after(() => race.dispose())
    race.parseArgs(['--timeout-sec', '180'])
    const before = Date.now()
    const cell = race.cell(rt, {
      target: 'http://127.0.0.1:1',
      engineId: 'coding-swarm-coordinator',
    })
    t.after(() => cell.dispose())
    const { deadlineMs, signal } = cell.engineStop
    assert.ok(deadlineMs !== undefined && Number.isFinite(deadlineMs))
    assert.ok(deadlineMs >= before + 180_000 && deadlineMs <= Date.now() + 180_000)
    assert.equal(signal.aborted, false)
  })

  test('the engine signal aborts on a race stop; an unarmed cell carries no deadline', async t => {
    const proc = new EventEmitter()
    const rt = await createSeamScanRuntime({ target: 'http://127.0.0.1:1' })
    t.after(() => rt.dispose())
    const race = createArenaRaceStop(proc)
    t.after(() => race.dispose())
    const cell = race.cell(rt, {
      target: 'http://127.0.0.1:1',
      engineId: 'coding-swarm-coordinator',
    })
    t.after(() => cell.dispose())
    assert.equal('deadlineMs' in cell.engineStop, false)
    proc.emit('SIGTERM')
    assert.equal(cell.engineStop.signal.aborted, true)
  })
})

// ---- (c) shell source reads count in [host progress] --------------------------------------------------------------

const usage = { inputTokens: 1, cachedInputTokens: 0, outputTokens: 1, costUsd: 0 }
const reply = (text: string, toolCalls: SwarmLlmResponse['toolCalls'] = []): SwarmLlmResponse => ({
  text,
  toolCalls,
  finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
  usage,
  model: 'mock',
})
const bash = (id: string, command: string) => ({
  id,
  type: 'function' as const,
  function: { name: 'bash', arguments: JSON.stringify({ command }) },
})

describe('non-prove shell turns advance explores_since_prove', () => {
  test('source-reading turns grow the counter; history stays append-only', async () => {
    const seen: SwarmLlmRequest['messages'][] = []
    const script = [
      reply('read', [bash('c1', "sed -n '1,40p' /repos/app/api.ts")]),
      reply('grep', [bash('c2', 'rg -n requireAuth /repos/app')]),
      reply('read', [bash('c3', 'cat /repos/app/guard.ts')]),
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
    const counters = new Map<string, number>()
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      allowedOrigins: [ORIGIN],
      llm,
      personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
      broker: {
        send: async () => ({ status: 200, headers: {}, body: '{}' }),
        factLogCount: () => 0,
      },
      kernel: testKernelPort({
        prove: async input => ({ confirmed: false, oracle: input.oracle, reasonCode: 'no_diff' }),
        listOracles: () => ['bola'],
      }),
      vault: { listTemplates: () => [], roleDenialCount: () => 0 },
      browser: { navigate: async () => ({ status: 200 }) },
      surface: { read: () => null },
      repo: null,
      sandbox: { execBash: async () => ({ exitCode: 0, stdout: 'ok\n', stderr: '' }) },
      transcript: { recordTurn: () => {}, flush: async () => {} },
      telemetry: {
        recordCounter: (n, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d),
        spendUsd: () => 0.1,
        elapsedSec: () => 20,
      },
    }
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
      scratchDir: join(fresh('triage-seam-worker-'), 'w1'),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 64_000,
      toolOutputMaxBytes: 16_384,
      budgetUsd: 0.35,
      deadlineMs: 1_160_000,
      nowMs: () => 1_000_000,
    })
    assert.equal(r.turns, 4)
    for (let i = 1; i < seen.length; i += 1) {
      const prev = JSON.stringify(seen[i - 1])
      assert.equal(JSON.stringify(seen[i]!.slice(0, seen[i - 1]!.length)), prev, `turn ${i}`)
    }
    const progress = seen.slice(1).map(m => m.at(-1)!.content!)
    const rawProbeFacts =
      'browser_exchanges 0 · live_2xx 0 · live_3xx 0 · live_401 0 · live_4xx 0 · live_5xx 0 · ' +
      'live_other 0 · probes_since_prove 0 · '
    assert.deepEqual(progress, [
      '[host progress] spend $0.10/$0.35 · elapsed 20s/180s · turns 1 · explores_since_prove 1 · ' +
        'reads_since_live_probe 1 · ' +
        rawProbeFacts +
        'source_reads 1 · live_probes 0 · prove_calls 0',
      '[host progress] spend $0.10/$0.35 · elapsed 20s/180s · turns 2 · explores_since_prove 2 · ' +
        'reads_since_live_probe 2 · ' +
        rawProbeFacts +
        'source_reads 2 · live_probes 0 · prove_calls 0',
      '[host progress] spend $0.10/$0.35 · elapsed 20s/180s · turns 3 · explores_since_prove 3 · ' +
        'reads_since_live_probe 3 · ' +
        rawProbeFacts +
        'source_reads 3 · live_probes 0 · prove_calls 0',
    ])
    assert.equal(counters.get('coding_swarm_minimal.tool.sandbox_exec'), 3)
  })
})
