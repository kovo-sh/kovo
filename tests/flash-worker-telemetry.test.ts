/**
 * Flash scaling W0 per-worker telemetry (`<5s`, `$0`, real worker over a scripted LLM + a real `kovo.sqlite`):
 *   1. a worker session emits its billed `inputTokens` / `cachedInputTokens` / `outputTokens` / USD, its turn driver's
 *      profile failovers (re-keyed onto the response by the seam LLM port) and its TRUE `last_active_at_ms` (its last
 *      pre-stop tool commit, never the shutdown clock) once, as `coding_swarm.worker_usage.<workerId>.*` counters;
 *   2. a turn the provider served after the run stopped is billed but is no turn: zero transcript records, zero tool
 *      calls, `turn.served_after_stop` counted;
 *   3. the per-worker summary SQL reads those counters back from the real `events` schema (`kind` / `detail`).
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, test } from 'node:test'
import type { RuntimeTranscriptTurn } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { LLM_COUNTERS } from '../src/server/core/ports/llm-telemetry.ts'
import { COUNTERS_CHECKPOINT_EVENT } from '../src/server/engine/coding-swarm/seam-counters-checkpoint.ts'
import { createSeamLlmPort } from '../src/server/engine/coding-swarm/seam-llm-port.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmResponse,
  type SwarmLlmToolCall,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { markTextOnlySettle } from '../src/server/engine/live-transcript-writer.ts'
import {
  createLlmTurnTally,
  readTurnLlmCounters,
  rekeyTurnLlmCounters,
} from '../src/server/engine/live-turn-output.ts'
import { attachTurnUsage } from '../src/server/engine/swarm-worker.ts'
import { Store } from '../src/server/store.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'
import { liveRuntimeAtWall } from './helpers/virtual-host-runtime.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { inlineSandboxExecResult } from './helpers/sandbox-exec-result.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'
import { ok } from '../src/server/core/fx/result.ts'

const TARGET = 'http://app.test'
const PREFIX = 'coding_swarm.worker_usage.w1.'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (tag: string): string => {
  const d = mkdtempSync(join(tmpdir(), tag))
  dirs.push(d)
  return d
}

const bash = (id: string, command: string): SwarmLlmToolCall => ({
  id,
  type: 'function',
  function: { name: 'bash', arguments: JSON.stringify({ command }) },
})

/** A scripted response carrying driver counters exactly as the seam port re-keys them (`failovers` profile hops). */
function served(
  usage: SwarmLlmResponse['usage'],
  toolCalls: SwarmLlmToolCall[],
  failovers: number,
): SwarmLlmResponse {
  const res: SwarmLlmResponse = {
    text: 'step',
    toolCalls,
    finishReason: toolCalls.length > 0 ? 'tool_calls' : 'stop',
    usage,
    model: 'flash',
  }
  const driverActions = [{}]
  const tally = createLlmTurnTally()
  tally.bump(LLM_COUNTERS.profileFailovers, failovers)
  tally.seal(driverActions)
  return rekeyTurnLlmCounters(driverActions, res)
}

interface Run {
  readonly counters: Map<string, number>
  readonly turns: RuntimeTranscriptTurn[]
  readonly executed: string[]
  readonly result: Awaited<ReturnType<typeof runMinimalCodingWorker>>
}

/** Turn 1 (t=1000) runs one bash call that commits at t=2000; the run stops during turn 2 (shutdown at t=9000). */
async function runStoppedWorker(): Promise<Run> {
  const counters = new Map<string, number>()
  const turns: RuntimeTranscriptTurn[] = []
  const executed: string[] = []
  const ac = new AbortController()
  let clock = 0
  let n = 0
  const llm: SwarmLlmPort = {
    model: 'flash',
    calls: () => n,
    spendUsd: () => 0,
    complete: async () => {
      n += 1
      if (n === 1) {
        clock = 1_000
        const u = { inputTokens: 1_000, cachedInputTokens: 400, outputTokens: 50, costUsd: 0.002 }
        return served(u, [bash('c0', 'ls src')], 1)
      }
      clock = 9_000 // root shutdown: the run stops while this provider call is in flight...
      ac.abort()
      const u = { inputTokens: 1_200, cachedInputTokens: 1_000, outputTokens: 30, costUsd: 0.001 }
      return served(u, [bash('c1', 'ls late')], 2) // ...and it still resolves (billed)
    },
  }
  const rt: MinimalSwarmRuntime = {
    ...inertScanRuntimePorts(),
    hostRuntime: liveRuntimeAtWall(() => clock),
    allowedOrigins: [TARGET],
    personas: [],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      listOracles: () => [],
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: sourceRepoPort(),
    sandbox: {
      execBash: async ({ command }) => {
        executed.push(command)
        clock = 2_000
        return inlineSandboxExecResult({ stdout: 'ok' })
      },
    },
    transcript: { recordTurn: t => void turns.push(t), flush: async () => {} },
    telemetry: {
      recordEvent: () => undefined,
      recordCounter: (name, delta = 1) =>
        void counters.set(name, (counters.get(name) ?? 0) + delta),
      spendUsd: () => 0,
      mainPartMoney: () => moneyLeft(1, 0),
      elapsedSec: () => 0,
    },
  }
  const root = tempDir('flash-worker-telemetry-')
  const result = await runMinimalCodingWorker({
    role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
    rt,
    llm,
    board: new SwarmBoard(),
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'repo:svc',
    target: TARGET,
    sessionId: 's-w1',
    ...hostOnlySession(join(root, 'w1')),
    signal: ac.signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: 16_384,
  })
  return { counters, turns, executed, result }
}

const EXPECTED = {
  served_turns: 2,
  input_tokens: 2_200,
  cached_input_tokens: 1_400,
  output_tokens: 80,
  usd_micro: 3_000,
  failovers: 3,
  last_active_at_ms: 2_000,
}

describe('per-worker usage telemetry', () => {
  test('tokens, USD, failovers and the true last-active time are emitted once per worker', async () => {
    const { counters } = await runStoppedWorker()
    const usage = Object.fromEntries(
      [...counters]
        .filter(([k]) => k.startsWith(PREFIX))
        .map(([k, v]) => [k.slice(PREFIX.length), v]),
    )
    assert.deepEqual(usage, EXPECTED)
  })

  test('a turn served after the stop is billed but never recorded, counted or executed', async () => {
    const { counters, turns, executed, result } = await runStoppedWorker()
    assert.equal(result.stopReason, 'aborted')
    assert.equal(result.turns, 1, 'only the pre-stop turn counts')
    assert.deepEqual(executed, ['ls src'], 'the late tool call never ran')
    const assistant = turns.filter(t => t.role === 'assistant')
    assert.equal(assistant.length, 1, 'zero transcript records for the post-stop turn')
    assert.ok(
      turns.every(t => t.timestampMs !== undefined && t.timestampMs < 9_000),
      'no turn record stamped at shutdown',
    )
    assert.equal(counters.get('coding_swarm_minimal.turn.served_after_stop'), 1)
    assert.equal(counters.get('coding_swarm_minimal.turn'), 1)
  })

  test('the seam LLM port re-keys the driver turn counters onto its response', async () => {
    const port = createSeamLlmPort(
      {
        model: 'flash',
        contextWindow: 128_000,
        turnDriver: async () => {
          const actions = [markTextOnlySettle({ tool: 'complete', summary: 'done' })]
          attachTurnUsage(actions, { actualInputTokens: 10, actualOutputTokens: 2, costUsd: 0 })
          const tally = createLlmTurnTally()
          tally.bump(LLM_COUNTERS.profileFailovers, 2)
          const turn = ok(actions as never)
          tally.seal(turn)
          return turn
        },
      },
      () => {},
    )
    const res = await port.complete({ messages: [{ role: 'user', content: 'hi' }] })
    assert.equal(readTurnLlmCounters(res)?.[LLM_COUNTERS.profileFailovers], 2)
  })
})

/** The per-worker summary query: `events.kind` / `events.detail` (JSON) of the real `kovo.sqlite` schema. */
const WORKER_USAGE_SQL = `
  SELECT j.key AS name, j.value AS value
    FROM events e, json_each(json_extract(e.detail, '$.engineCounters')) j
   WHERE e.run_id = ? AND e.kind = ? AND j.key LIKE 'coding_swarm.worker_usage.%'
     AND e.id = (SELECT max(id) FROM events WHERE run_id = ? AND kind = ?)`

describe('telemetry summary SQL against the real kovo.sqlite schema', () => {
  test('reads per-worker usage counters through the kind / detail columns', async () => {
    const { counters } = await runStoppedWorker()
    const dir = tempDir('flash-worker-telemetry-db-')
    const storage = new Store(dir)
    let runId: string
    try {
      const project = storage.createProject({
        requestId: randomUUID(),
        name: 'Telemetry Summary',
        seeds: ['https://app.example.com'],
      })
      runId = storage.createRun({
        requestId: randomUUID(),
        projectId: project.id,
        goal: 'per-worker telemetry summary',
        capabilityTier: 2,
        approvedPersonaIds: [],
        budgetUsd: 1,
        budgetRequests: 0,
        maxRpsPerOrigin: 1,
        workerConcurrency: 1,
        workerMaxTurns: 1,
      }).id
      const engineCounters = Object.fromEntries(
        [...counters].sort(([a], [b]) => a.localeCompare(b)),
      )
      const detail = {
        trigger: 'stop_gate',
        seq: 1,
        stopGateReason: null,
        engineCounters,
        brokerRefusals: {},
      }
      storage.event(runId, COUNTERS_CHECKPOINT_EVENT, 'counters', detail)
      storage.flushNow()
    } finally {
      storage.close()
    }
    const db = new DatabaseSync(join(dir, 'kovo.sqlite'), { readOnly: true })
    try {
      const cols = new Set(
        (db.prepare('PRAGMA table_info(events)').all() as { name: string }[]).map(c => c.name),
      )
      assert.ok(cols.has('kind') && cols.has('detail'), 'events carries kind + detail')
      const rows = db
        .prepare(WORKER_USAGE_SQL)
        .all(runId, COUNTERS_CHECKPOINT_EVENT, runId, COUNTERS_CHECKPOINT_EVENT) as {
        name: string
        value: number
      }[]
      const read = Object.fromEntries(rows.map(r => [r.name.slice(PREFIX.length), r.value]))
      assert.deepEqual(read, EXPECTED)
    } finally {
      db.close()
    }
  })
})
