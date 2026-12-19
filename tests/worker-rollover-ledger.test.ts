/**
 * Worker context rollover (`WorkerSession`):
 *   1. single-count overflow math: the provider `inputTokens + outputTokens` re-base the estimate and only user / tool
 *      turns appended since add bytes (at the one registered `LLM_CHARS_PER_TOKEN`); the assistant turn already rides
 *      in `outputTokens` and is never re-added;
 *   2. write-once archives: each rollover writes `sessions/<conv>.jsonl` (the closing conversation verbatim, one message
 *      per line) and `checkpoints/r<N>.md` exactly once; an existing archive fails loudly and is never overwritten;
 *   3. the fresh conversation opens with pointers only (zero tail carry-over of the prior conversation).
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { LLM_CHARS_PER_TOKEN } from '../src/server/core/budgets/run-safety-budgets-llm.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmMessage } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { WorkerSession } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})

function session() {
  const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-rollover-ledger-'))
  dirs.push(scratchDir)
  const counters = new Map<string, number>()
  const count = (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d)
  const rt = {
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: { recordCounter: count, spendUsd: () => 0, elapsedSec: () => 0 },
    surface: { read: () => null },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: null,
  } as unknown as MinimalSwarmRuntime
  const board = new SwarmBoard(() => {})
  const s = new WorkerSession({
    o: {
      rt,
      board,
      workerId: 'w1',
      area: 'src/api',
      sessionId: 'run:w1',
      scratchDir,
      contextWindow: 10_000,
      role: { kind: 'child', mode: 'audit', brief: 'BRIEF' },
    },
    scratch: new WorkerScratch(scratchDir, undefined),
    systemPrompt: 'SYSTEM',
    outputsDir: join(scratchDir, 'outputs'),
    now: () => 0,
    counter: (n, d) => count(`coding_swarm_minimal.${n}`, d),
    swarmCounter: (n, d) => count(`coding_swarm.${n}`, d),
    stats: () => ({ turns: 3, toolCalls: 1, spills: 0 }),
  })
  return { s, board, counters, scratchDir }
}

const usage = (inputTokens: number, outputTokens: number) => ({
  usage: { inputTokens, outputTokens, cachedInputTokens: 0, costUsd: 0 },
})

const assistantTurn = (text: string): SwarmLlmMessage => ({
  role: 'assistant',
  content: text,
  tool_calls: [
    { id: 'c1', type: 'function', function: { name: 'bash', arguments: '{"command":"ls"}' } },
  ],
})

describe('worker rollover: single-count overflow math', () => {
  it('re-adds no assistant bytes and counts tool bytes once at the registered ratio', async () => {
    // Window 10k x ratio 0.8 = 8000 tokens; 7000 + 999 reported leaves exactly one token of headroom.
    const { s } = session()
    await s.open()
    s.noteResponse(usage(7_000, 999))
    await s.append(assistantTurn('a'.repeat(400_000)))
    await s.checkpointIfOverflowing()
    assert.equal(s.checkpointResets, 0, 'the assistant turn is already in outputTokens')
    await s.append({ role: 'tool', tool_call_id: 'c1', content: 't'.repeat(LLM_CHARS_PER_TOKEN) })
    await s.checkpointIfOverflowing()
    assert.equal(s.checkpointResets, 1, 'one tool token crosses the ratio')
  })
})

describe('worker rollover: write-once archives + pointer-only opening', () => {
  it('archives each closing conversation verbatim and never rewrites an earlier archive', async () => {
    const { s, board, counters, scratchDir } = session()
    await s.open()
    board.postNote('w1', 'OWN-NOTE kept in the ledger')
    s.noteResponse(usage(100, 10))
    await s.append(assistantTurn('PRIOR-ASSISTANT-TAIL'))
    const closing = s.snapshot()
    await s.checkpointAndReset()

    const archive = join(scratchDir, 'sessions', 'w1.jsonl')
    const lines = readFileSync(archive, 'utf8').trimEnd().split('\n')
    assert.deepEqual(
      lines.map(l => JSON.parse(l) as unknown),
      closing.map(m => JSON.parse(JSON.stringify(m)) as unknown),
    )
    const ledger = join(scratchDir, 'checkpoints', 'r1.md')
    const ledgerText = readFileSync(ledger, 'utf8')
    assert.match(ledgerText, /# Resuming from checkpoint 1 — w1 @ src\/api/)
    assert.match(ledgerText, /My board events:\n.*OWN-NOTE kept in the ledger/)

    const opening = s.snapshot()
    assert.equal(opening.length, 2, 'system prompt + pointer opening')
    const text = opening[1]!.content ?? ''
    assert.ok(text.includes(`checkpoint ledger: ${ledger}`), text)
    assert.ok(text.includes(`jq -r 'select(.role=="assistant") | .content' ${archive}`), text)
    assert.ok(!text.includes('PRIOR-ASSISTANT-TAIL'), 'zero tail carry-over')
    assert.ok(!text.includes('OWN-NOTE'), 'own posts are read from the ledger')

    await s.checkpointAndReset()
    assert.equal(readFileSync(archive, 'utf8'), `${lines.join('\n')}\n`, 'r0 archive untouched')
    assert.equal(readFileSync(ledger, 'utf8'), ledgerText, 'r1 ledger untouched')
    assert.equal(
      readFileSync(join(scratchDir, 'sessions', 'w1.r1.jsonl'), 'utf8')
        .trimEnd()
        .split('\n').length,
      2,
    )
    assert.match(readFileSync(join(scratchDir, 'checkpoints', 'r2.md'), 'utf8'), /checkpoint 2/)
    assert.equal(counters.get('coding_swarm_minimal.checkpoint.ledger_written'), 2)
  })

  it('fails loudly instead of overwriting an existing archive', async () => {
    const { s, scratchDir, counters } = session()
    await s.open()
    mkdirSync(join(scratchDir, 'checkpoints'), { recursive: true })
    const ledger = join(scratchDir, 'checkpoints', 'r1.md')
    writeFileSync(ledger, 'EARLIER')
    await assert.rejects(s.checkpointAndReset(), { code: 'EEXIST' })
    assert.equal(readFileSync(ledger, 'utf8'), 'EARLIER')
    assert.equal(counters.get('coding_swarm_minimal.checkpoint.ledger_written'), undefined)
  })
})
