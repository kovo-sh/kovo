/**
 * Transcript commit-ACK durability, pre-aborted run signals, and deterministic tool-call pairing:
 *
 *   - a SQLite write refusal AFTER an earlier committed row flags `transcriptInvariantOk: false` (the earlier row never
 *     masks the dropped turn) and the completion event carries the recorded / committed / dropped counts;
 *   - a pre-aborted `runSignal` (or worker signal) fails `openWorkspace` / `execBash` at once with zero pool acquires;
 *   - interleaved, duplicate-id, id-less and orphan tool calls/results pair deterministically in call order.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { KovoEngine, KovoScanRuntime } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { runCodingSwarmOnSeam } from '../src/server/engine/coding-swarm/index.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import {
  readTranscriptToolCalls,
  UNANSWERED_TOOL_CALL_RESULT,
} from '../src/server/engine/coding-swarm/transcript-tool-calls.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import { createV9DurableTranscriptWriter } from '../src/server/engine/live-transcript-writer.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { NO_FRONTIER_STORE, ZERO_SEAM_METRICS } from './helpers/seam-test-factory.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}
const refuseInserts = (sessionPath: string): void => {
  using db = new DatabaseSync(sessionPath)
  db.exec(`CREATE TRIGGER refuse_transcript_write BEFORE INSERT ON entries
    BEGIN SELECT RAISE(ABORT, 'test transcript write refused'); END`)
}

describe('durable transcript commit acknowledgments', () => {
  it('flush resolves the ACK state and counts every row after a refused batch as dropped', async () => {
    const directory = tempDir('kovo-transcript-ack-')
    const errors: string[] = []
    const writer = createV9DurableTranscriptWriter({
      directory,
      sessionId: 'ack-1',
      onError: m => errors.push(m),
    })
    const turn = (n: number) =>
      writer.recordTurn({
        assetId: 'a',
        branchId: 'b',
        turn: n,
        turnsExecuted: n,
        text: `t${n}`,
        entries: [],
      })
    turn(1)
    assert.deepEqual(await writer.flush(), { recorded: 1, committed: 1, dropped: 0, error: null })
    refuseInserts(writer.sessionPath)
    turn(2)
    const refused = await writer.flush()
    assert.equal(refused.committed, 1)
    assert.equal(refused.dropped, 1)
    assert.match(refused.error ?? '', /could not persist turns 2\.\.2/)
    turn(3) // degraded writer: counted, never silently discarded
    await writer.close()
    assert.deepEqual(writer.durability(), {
      recorded: 3,
      committed: 1,
      dropped: 2,
      error: refused.error,
    })
    assert.equal(writer.turnsWritten(), 1)
    assert.equal(errors.length, 1, 'onError still fires once')
  })

  it('flags transcriptInvariantOk=false when a later turn is refused after an earlier committed row', async () => {
    const directory = tempDir('kovo-seam-ack-')
    const events: { kind: string; detail: Record<string, unknown> }[] = []
    const turns: number[] = []
    const seam = {
      hostRuntime: liveHostRuntime,
      v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
      storage: {
        event: (
          _r: string | null,
          kind: string,
          _m: string,
          detail: Record<string, unknown> = {},
        ) => void events.push({ kind, detail }),
        listEndpoints: () => [],
        run: (id: string) => ({ id, approvedPersonaIds: [], budgetUsd: 1, spentUsd: 0 }),
      },
      frontierStore: NO_FRONTIER_STORE,
      getMetrics: ZERO_SEAM_METRICS,
      v9Transport: async () => ({ status: 200, exchangeId: 'ex-1', headers: {}, bodyText: '' }),
      allowedOrigins: ['http://app.test:8080'],
      principals: [],
      swarmRuntime: {
        persistSwarmLead: () => {}, // no durable run board in this harness
        factLog: new HostFactLog(),
        personas: new Map(),
      },
      transcript: { directory, sessionId: 'seam-ack' },
      onTurn: (r: { turnsExecuted: number }) => void turns.push(r.turnsExecuted),
    } as unknown as V9Option7ExecutionSeam
    const say = (rt: KovoScanRuntime, turnIndex: number) =>
      rt.transcript!.recordTurn({
        sessionId: 'w1',
        turnIndex,
        role: 'assistant',
        content: `turn ${turnIndex}`,
      })
    const engine: KovoEngine = {
      id: 'ack-engine',
      async run(rt, cfg) {
        await say(rt, 0)
        await rt.transcript!.flush() // turn 0 commits durably
        refuseInserts(join(directory, 'agent-sessions', 'seam-ack.sqlite'))
        await say(rt, 1)
        await rt.transcript!.flush() // turn 0 row is committed by now; turn 1 batch is refused
        return {
          engineId: 'ack-engine',
          target: cfg.target,
          confirmedCount: 0,
          nonAuthzConfirmedCount: 0,
          confirmedByOracle: {},
          distinct2xxOps: 0,
          twoXxRate: 0,
          turnsUsed: 2,
          spendUsd: 0,
          elapsedSec: 0,
        }
      },
    }
    assert.equal(await runCodingSwarmOnSeam(seam, { id: 'run-ack' }, engine), true)
    assert.deepEqual(turns, [1, 2])
    const completed = events.find(e => e.kind === 'v9.option7.completed')
    assert.ok(completed, JSON.stringify(events.map(e => e.kind)))
    const swarm = completed.detail['swarm'] as Record<string, unknown>
    assert.equal(swarm['turnsUsed'], 2)
    assert.equal(swarm['durableTranscriptTurns'], 1)
    assert.equal(
      swarm['transcriptInvariantOk'],
      false,
      'the earlier committed row never masks the dropped turn',
    )
    const ack = completed.detail['transcriptDurability'] as Record<string, unknown>
    assert.equal(ack['recorded'], 2)
    assert.equal(ack['committed'], 1)
    assert.equal(ack['dropped'], 1)
    assert.ok(events.some(e => e.kind === 'v9.option7.transcript_error'))
  })
})

describe('pre-aborted run signals never open a workspace lease', () => {
  const pool = () => {
    const acquired: AbortSignal[] = []
    return {
      acquired,
      acquire: async (signal: AbortSignal) => {
        acquired.push(signal)
        throw new Error('pool must not be reached')
      },
    }
  }
  const replDirs = () => readdirSync(tmpdir()).filter(n => n.startsWith('kovo-repl-')).length

  it('a pre-aborted runSignal rejects openWorkspace and execBash immediately with zero acquires', async () => {
    const p = pool()
    const counters: string[] = []
    const run = new AbortController()
    run.abort(new Error('operator stop'))
    const before = replDirs()
    const sandbox = createSeamSandbox({
      timeline: UNRECORDED_TURN0,
      leaseMode: 'sticky_workspace',
      pool: p,
      runSignal: run.signal,
      bump: name => void counters.push(name),
      seedSharedPlane: () => undefined,
    })
    const started = performance.now()
    await assert.rejects(
      sandbox.openWorkspace('w1', new AbortController().signal),
      /closed or aborted: operator stop/,
    )
    await assert.rejects(sandbox.port.execBash({ command: 'true' }), /closed or aborted/)
    checkPerfBudget({
      file: import.meta.filename,
      name: 'a-pre-aborted-runsignal-rejects-openworkspace',
      ms: performance.now() - started,
      budgetMs: 50,
    })
    await sandbox.dispose()
    assert.equal(p.acquired.length, 0, 'no container lease requested')
    assert.equal(replDirs(), before, 'no scratch dir staged')
    assert.deepEqual(counters, [], 'no workspace opened, no shell call counted')
  })

  it('a pre-aborted worker signal rejects its own workspace without closing the sandbox', async () => {
    const p = pool()
    const sandbox = createSeamSandbox({
      timeline: UNRECORDED_TURN0,
      leaseMode: 'sticky_workspace',
      pool: p,
      bump: () => undefined,
      seedSharedPlane: () => undefined,
    })
    const worker = new AbortController()
    worker.abort(new Error('worker cancelled'))
    await assert.rejects(sandbox.openWorkspace('w2', worker.signal), /worker cancelled/)
    await assert.rejects(sandbox.port.execBash({ command: 'true' }), /pool must not be reached/)
    assert.equal(p.acquired.length, 1, 'only the run-level execBash reached the pool')
    await sandbox.dispose()
  })
})

describe('deterministic tool-call / tool-result pairing', () => {
  const call = (id: unknown, name: string, args: unknown) => ({ id, name, arguments: args })

  it('pairs interleaved results in call order and keeps duplicate ids as distinct slots', () => {
    const calls = readTranscriptToolCalls(
      {
        toolCalls: [
          call('c1', 'bash', '{"command":"ls"}'),
          call('c1', 'bash', '{"command":"pwd"}'),
          call(undefined, 'http_send', '{"path":"/x"}'),
          call('c4', 'repo_search', 'not json'),
        ],
      },
      'w1:3',
    )
    calls.addResult({ toolCallId: 'c4', content: 'r4', isError: false })
    calls.addResult({ toolCallId: 'c1', content: 'r1a', isError: false })
    calls.addResult({ toolCallId: 'c1', content: 'r1b', isError: true })
    calls.addResult({ content: 'r3', isError: false }) // id-less: first unanswered call
    const entries = calls.finish()
    assert.deepEqual(
      entries.map(e => [e.callId, e.tool, e.result, e.isError === true]),
      [
        ['c1', 'bash', 'r1a', false],
        ['w1:3:1', 'bash', 'r1b', true],
        ['w1:3:2', 'http_send', 'r3', false],
        ['c4', 'repo_search', 'r4', false],
      ],
    )
    assert.deepEqual(entries[1]!.arguments, { command: 'pwd' })
    assert.deepEqual(entries[3]!.arguments, { malformedArguments: 'not json' })
    assert.deepEqual(
      calls.diagnostics.map(d => `${d.defect}@${d.callId}`),
      ['tool_call_duplicate_id@w1:3:1', 'tool_call_missing_id@w1:3:2'],
    )
    assert.equal(calls.finish(), entries, 'finish is idempotent')
    assert.equal(calls.diagnostics.length, 2)
  })

  it('keeps malformed and unanswered calls plus orphan results, in order, with diagnostics', () => {
    const calls = readTranscriptToolCalls(
      { toolCalls: [null, call('a', 'bash', { command: 'ls' }), call('b', 'bash', '{}')] },
      's:0',
    )
    calls.addResult({ toolCallId: 'b', content: 'rb', isError: false })
    calls.addResult({ toolCallId: 'b', content: 'rb-again', isError: false })
    calls.addResult({ toolCallId: 'zz', content: 'rz', isError: false })
    const entries = calls.finish()
    assert.deepEqual(
      entries.map(e => [e.callId, e.result]),
      [
        ['s:0:0', UNANSWERED_TOOL_CALL_RESULT],
        ['a', UNANSWERED_TOOL_CALL_RESULT],
        ['b', 'rb'],
        ['s:0:3', 'rb-again'],
        ['zz', 'rz'],
      ],
    )
    assert.deepEqual(entries[1]!.arguments, { malformedArguments: { command: 'ls' } })
    assert.equal(entries[0]!.isError, true)
    assert.deepEqual(
      calls.diagnostics.map(d => `${d.defect}@${d.callId}`),
      [
        'tool_call_missing_id@s:0:0',
        'tool_call_malformed@s:0:0',
        'tool_call_malformed@a',
        'tool_result_unmatched@s:0:3',
        'tool_result_unmatched@zz',
        'tool_call_unanswered@s:0:0',
        'tool_call_unanswered@a',
      ],
    )
  })

  it('decodes legacy persisted metadata (no turn calls) as unmatched results keeping their provider id', () => {
    const calls = readTranscriptToolCalls(undefined, 'w9:2')
    calls.addResult({ toolCallId: 'legacy-1', toolName: 'bash', content: 'ok', isError: false })
    calls.addResult({ content: 'no id', isError: false })
    assert.deepEqual(
      calls.finish().map(e => [e.callId, e.tool]),
      [
        ['legacy-1', 'bash'],
        ['w9:2:1', 'tool'],
      ],
    )
  })
})
