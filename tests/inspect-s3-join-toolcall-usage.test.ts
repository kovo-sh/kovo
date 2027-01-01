/**
 * INSPECT-W12 S3: an explore round `r<N>` joins back to the model tool call that ran it, and every durable transcript
 * turn row carries the served turn's billed usage.
 *
 *   - `exchanges/r<N>.call.json` (`{ toolCallId, sessionId }`) is written beside `r<N>.js` from the tool call's
 *     provider id (`dispatchCodingSwarmToolCall` -> `kovoRun` origin); its `toolCallId` is the durable row's
 *     `toolCall.id`, and the round's exchanges are archived as `r<N>-e<M>` (runTag `r<N>`).
 *   - A builtin relayed from inside a compound command has no provider call id: `toolCallId: null`, never a guess.
 *   - The assistant row's `data.usage` holds `model`, `durationMs`, input / cached / output tokens and `costUsd`;
 *     malformed usage metadata is dropped whole (never a partial record).
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import type {
  ExploreScriptOutcome,
  ExploreScriptInput,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import {
  createSeamTranscript,
  type SeamBridgeState,
} from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmPort } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import {
  createV9DurableTranscriptWriter,
  turnUsageMetadata,
} from '../src/server/engine/live-transcript-writer.ts'
import { readTurnUsage } from '../src/server/core/usage/turn-usage.ts'
import { inertScanRuntimePorts, UNRECORDED_LOOP } from './helpers/inert-scan-runtime-ports.ts'
import {
  noForkBoot,
  noOpenRounds,
  unwiredPremiseQuery,
} from './helpers/kernel-port-test-factory.ts'
import { hostOnlySession } from './helpers/worker-session-options.ts'
import { moneyLeft } from './helpers/main-part-money.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { sourceRepoPort } from './helpers/source-repo.ts'

const TARGET = 'http://app.test'
const SESSION = 's-w1'
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

const OUTCOME: ExploreScriptOutcome = {
  ok: true,
  exitCode: 0,
  consoleLines: ['hi'],
  notes: [],
  browserExchanges: 0,
  exchanges: [],
}
const USAGE = { inputTokens: 1200, cachedInputTokens: 800, outputTokens: 64, costUsd: 0.0042 }

/** Turn 1: two explore calls (two rounds); every later turn is text only. */
function scriptedLlm(): SwarmLlmPort {
  let calls = 0
  const explore = (id: string, n: number) => ({
    id,
    type: 'function' as const,
    function: {
      name: 'bash',
      arguments: JSON.stringify({ command: 'kovo-run', stdin: `console.log(${n})` }),
    },
  })
  return endsByTask({
    model: 'flash-test',
    contextWindow: 200_000,
    calls: () => calls,
    spendUsd: () => 0,
    async complete() {
      calls += 1
      const toolCalls = calls === 1 ? [explore('call_a', 1), explore('call_b', 2)] : []
      const finishReason = toolCalls.length > 0 ? 'tool_calls' : 'stop'
      return { text: `turn ${calls}`, toolCalls, finishReason, usage: USAGE, model: 'flash-test' }
    },
  })
}

describe('INSPECT S3: toolCallId <-> round <-> exchange join and per-turn usage', () => {
  it('joins each explore round to its durable tool call and persists turn usage', async () => {
    const dataDir = tempDir('kovo-s3-data-')
    const scratchDir = join(tempDir('kovo-s3-scratch-'), 'w1')
    const writer = createV9DurableTranscriptWriter({ directory: dataDir, sessionId: SESSION })
    const st = {
      runId: 'run-s3',
      seam: { transcript: { directory: dataDir, sessionId: SESSION, secrets: [] } },
      counters: new Map(),
      refusals: new Map(),
      visited: new Set(),
      bump: () => {},
    } as unknown as SeamBridgeState
    const binding = createSeamTranscript(st, writer, UNRECORDED_LOOP)
    const explores: ExploreScriptInput[] = []
    const llm = scriptedLlm()
    const rt: MinimalSwarmRuntime = {
      ...inertScanRuntimePorts(),
      allowedOrigins: [TARGET],
      llm,
      personas: [{ id: 'a', authenticated: true, tenant: 't1', role: null }],
      broker: { send: async () => ({ status: 200, headers: {}, body: '' }), factLogCount: () => 0 },
      kernel: {
        drainProofs: noOpenRounds,
        observedForkBootMs: noForkBoot,
        queryRbacPremise: unwiredPremiseQuery,
        postSourceLead: () => {},
        listOracles: () => ['tenancy_canary'],
        runProofScript: async () => assert.fail('no prove in this run'),
        runExploreScript: async i => (explores.push(i), OUTCOME),
      },
      vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
      repo: sourceRepoPort(),
      transcript: binding.port,
      telemetry: {
        recordEvent: () => undefined,
        recordCounter: () => {},
        spendUsd: () => 0,
        mainPartMoney: () => moneyLeft(50, 0),
        elapsedSec: () => 1,
      },
      surface: { read: () => null },
    }
    await runMinimalCodingWorker({
      role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
      rt,
      llm,
      board: new SwarmBoard(),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'repo:svc',
      target: TARGET,
      sessionId: SESSION,
      ...hostOnlySession(scratchDir),
      signal: new AbortController().signal,
      admitTurn: () => true,
      contextWindow: 32_000,
      toolOutputMaxBytes: 16_384,
      runway: { kind: 'bounded', budgetUsd: 50, deadlineMs: () => null },
    })
    await binding.port.flush()
    await writer.close()

    // Round -> tool call: each `r<N>.call.json` names the call that ran round N (runTag `r<N>` archives `r<N>-e<M>`).
    const callOf = (round: string) =>
      JSON.parse(readFileSync(join(scratchDir, 'exchanges', `${round}.call.json`), 'utf8')) as {
        toolCallId: string | null
        sessionId: string
      }
    const byScript = new Map(explores.map(e => [e.script, e.archive!.runTag]))
    const roundOf = (exchangeId: string) => exchangeId.slice(0, exchangeId.indexOf('-e'))
    for (const [script, toolCallId] of [
      ['console.log(1)', 'call_a'],
      ['console.log(2)', 'call_b'],
    ] as const) {
      const round = byScript.get(script)!
      assert.match(round, /^r\d+$/)
      assert.deepEqual(callOf(roundOf(`${round}-e1`)), { toolCallId, sessionId: SESSION })
    }

    // Tool call -> durable row: the call ids are the persisted `toolCall` blocks; usage rides on `data.usage`.
    const db = new DatabaseSync(join(dataDir, 'agent-sessions', `${SESSION}.sqlite`), {
      readOnly: true,
    })
    try {
      const rows = (db.prepare('SELECT record FROM entries').all() as Array<{ record: string }>)
        .map(r => JSON.parse(r.record) as Record<string, unknown>)
        .filter(r => r['kind'] === 'v9.option7.turn')
      assert.ok(rows.length >= 2, 'the tool-call turn plus the settling text-only turn(s)')
      const first = rows[0]!
      const blocks = (first['model'] as Array<{ role: string; content: unknown[] }>)[0]!.content
      const ids = blocks
        .filter(
          (b): b is { type: string; id: string } => (b as { type: string }).type === 'toolCall',
        )
        .map(b => b.id)
      assert.deepEqual(ids, ['call_a', 'call_b'])
      for (const row of rows) {
        const usage = (row['data'] as { usage: Record<string, unknown> }).usage
        assert.equal(usage['model'], 'flash-test')
        assert.equal(usage['inputTokens'], USAGE.inputTokens)
        assert.equal(usage['cachedInputTokens'], USAGE.cachedInputTokens)
        assert.equal(usage['outputTokens'], USAGE.outputTokens)
        assert.equal(usage['costUsd'], USAGE.costUsd)
        assert.ok(typeof usage['durationMs'] === 'number' && usage['durationMs'] >= 0)
      }
    } finally {
      db.close()
    }
  })

  it('a relayed round records toolCallId null', () => {
    const scratch = new WorkerScratch(tempDir('kovo-s3-relay-'), undefined)
    scratch.stageExploreScript('r1', 'a()', () => {}, { kind: 'relayed' }, 'sess')
    scratch.stageExploreScript(
      'r2',
      'b()',
      () => {},
      { kind: 'tool_call', toolCallId: 'c9' },
      'sess',
    )
    const read = (id: string) =>
      JSON.parse(readFileSync(join(scratch.exploreDir, `${id}.call.json`), 'utf8')) as unknown
    assert.deepEqual(read('r1'), { toolCallId: null, sessionId: 'sess' })
    assert.deepEqual(read('r2'), { toolCallId: 'c9', sessionId: 'sess' })
  })

  it('usage metadata round-trips through readTurnUsage and malformed usage is dropped whole', () => {
    const meta = turnUsageMetadata({ model: 'm', usage: USAGE }, 1500)
    assert.equal(meta.model, 'm')
    assert.equal(meta.cachedInputTokens, USAGE.cachedInputTokens)
    assert.deepEqual(readTurnUsage(meta), { model: 'm', durationMs: 1500, ...USAGE })
    assert.equal(readTurnUsage(undefined), undefined)
    assert.equal(readTurnUsage({ usage: { ...meta.usage, costUsd: Number.NaN } }), undefined)
    assert.equal(readTurnUsage({ usage: { ...meta.usage, outputTokens: -1 } }), undefined)
    assert.equal(readTurnUsage({ usage: { ...meta.usage, model: 7 } }), undefined)
  })
})
