/**
 * Worker checkpoint capsule host state (`worker-checkpoint-state.ts` + `WorkerScratch` explore scripts):
 *   1. `LastReasoning` ADT: the newest assistant prose is `text`, a prose-less reasoning turn is a
 *      `transcript_pointer` at its 1-based archive line, otherwise `none`;
 *   2. the rollover opening header carries pointers only (zero tail carry-over) while the write-once ledger holds the
 *      verbatim last prose, counted `checkpoint.host_state_rendered`;
 *   3. explore scripts are single-sourced on disk as `exchanges/r<N>.js` (counted `explore_script_persisted`), read back
 *      in round order by `--from r<N>`, survive a rollover, and reject malformed ids / planted non-regular files.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it } from 'node:test'
import { proveScriptSourceOf } from '../src/server/engine/coding-swarm/kovo-run-render.ts'
import { WorkerScratch } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { SwarmLlmMessage } from '../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { WorkerSession } from '../src/server/engine/coding-swarm/worker-checkpoint.ts'
import {
  buildCheckpointHostState,
  renderCheckpointHeader,
  type CheckpointHostStateInput,
} from '../src/server/engine/coding-swarm/worker-checkpoint-state.ts'
import type { MinimalSwarmRuntime } from '../src/server/engine/coding-swarm/worker-loop.ts'

const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = mkdtempSync(join(tmpdir(), 'kovo-capsule-state-'))
  dirs.push(d)
  return d
}

function session() {
  const scratchDir = tmp()
  const counters = new Map<string, number>()
  const count = (n: string, d = 1) => void counters.set(n, (counters.get(n) ?? 0) + d)
  const rt = {
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: { recordCounter: count, spendUsd: () => 0, elapsedSec: () => 0 },
    surface: { read: () => null },
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    repo: null,
  } as unknown as MinimalSwarmRuntime
  const scratch = new WorkerScratch(scratchDir, undefined)
  const s = new WorkerSession({
    o: {
      rt,
      board: new SwarmBoard(() => {}),
      workerId: 'w1',
      area: 'src/api',
      sessionId: 'run:w1',
      scratchDir,
      contextWindow: 10_000,
      role: { kind: 'child', mode: 'audit', brief: 'BRIEF' },
    },
    scratch,
    systemPrompt: 'SYSTEM',
    outputsDir: join(scratchDir, 'outputs'),
    now: () => 0,
    counter: (n, d) => count(`coding_swarm_minimal.${n}`, d),
    swarmCounter: (n, d) => count(`coding_swarm.${n}`, d),
    stats: () => ({ turns: 3, toolCalls: 1, spills: 0 }),
  })
  return { s, scratch, counters, scratchDir, count }
}

const reasoningTurn: SwarmLlmMessage = {
  role: 'assistant',
  content: '',
  reasoning: {
    wire: 'chat_completions',
    blocks: [{ thinking: 'THOUGHT', signature: null, redacted: false }],
  } as unknown as NonNullable<SwarmLlmMessage['reasoning']>,
}

function input(messages: readonly SwarmLlmMessage[]): CheckpointHostStateInput {
  return {
    reset: 1,
    workerId: 'w1',
    area: 'src/api',
    turns: 2,
    toolCalls: 1,
    spills: 0,
    ledger: '/s/checkpoints/r1.md',
    archive: '/s/sessions/w1.jsonl',
    sessionsDir: '/s/sessions',
    spillDir: '/s/outputs',
    exploreDir: '/s/exchanges',
    exploreScripts: [],
    closing: { id: 'w1', messages },
  }
}

describe('checkpoint host state: LastReasoning ADT', () => {
  it('prefers the newest assistant prose, points at a prose-less reasoning turn, else none', () => {
    const sys: SwarmLlmMessage = { role: 'system', content: 'SYS' }
    const prose: SwarmLlmMessage = { role: 'assistant', content: 'PROSE' }
    const tool: SwarmLlmMessage = { role: 'tool', content: 'out', tool_call_id: 'c1' }
    assert.deepEqual(
      buildCheckpointHostState(input([sys, reasoningTurn, prose, tool])).lastReasoning,
      {
        kind: 'text',
        text: 'PROSE',
      },
    )
    const ptr = buildCheckpointHostState(input([sys, prose, reasoningTurn, tool]))
    assert.deepEqual(ptr.lastReasoning, { kind: 'transcript_pointer', line: 3, blocks: 1 })
    assert.match(renderCheckpointHeader(ptr), /sed -n '3p' \/s\/sessions\/w1\.jsonl \| jq/)
    const none = buildCheckpointHostState(input([sys, tool]))
    assert.deepEqual(none.lastReasoning, { kind: 'none' })
    assert.match(renderCheckpointHeader(none), /Closing reasoning: none/)
    assert.match(renderCheckpointHeader(none), /Explore scripts: none persisted yet/)
  })
})

describe('checkpoint host state: pointer-only opening, verbatim ledger', () => {
  it('keeps the last prose out of the fresh session and in the write-once ledger', async () => {
    const { s, scratch, counters, scratchDir, count } = session()
    await s.open()
    scratch.stageExploreScript('r1', 'kovo.http("/a")', n => count(`coding_swarm_minimal.${n}`))
    scratch.stageExploreScript('r2', 'kovo.http("/b")', n => count(`coding_swarm_minimal.${n}`))
    s.noteResponse({ usage: { inputTokens: 1, outputTokens: 1, cachedInputTokens: 0, costUsd: 0 } })
    await s.append({ role: 'assistant', content: 'LAST-PROSE-TAIL' })
    await s.checkpointAndReset()

    const opening = s.snapshot()[1]!.content ?? ''
    assert.ok(!opening.includes('LAST-PROSE-TAIL'), 'zero tail carry-over')
    const ledger = join(scratchDir, 'checkpoints', 'r1.md')
    assert.ok(opening.includes(`Closing reasoning: verbatim in ${ledger}`), opening)
    assert.ok(
      opening.includes(`Explore scripts: 2 persisted at ${join(scratchDir, 'exchanges')}/r<N>.js`),
    )
    assert.ok(opening.includes('--from r2'), opening)
    assert.match(readFileSync(ledger, 'utf8'), /## Last reasoning\nLAST-PROSE-TAIL\n$/)
    assert.equal(counters.get('coding_swarm_minimal.checkpoint.host_state_rendered'), 1)
    assert.equal(counters.get('coding_swarm_minimal.explore_script_persisted'), 2)
  })
})

describe('explore scripts: single-source disk archive', () => {
  it('persists r<N>.js, lists ids in round order, and serves --from from disk', () => {
    const root = tmp()
    const scratch = new WorkerScratch(root, undefined)
    assert.deepEqual([...scratch.exploreScripts.keys()], [])
    const counted: string[] = []
    for (const n of [1, 2, 10]) scratch.stageExploreScript(`r${n}`, `S${n}`, c => counted.push(c))
    assert.equal(readFileSync(join(root, 'exchanges', 'r10.js'), 'utf8'), 'S10')
    writeFileSync(join(root, 'exchanges', 'r1-e1.body'), 'not a script')
    assert.deepEqual([...scratch.exploreScripts.keys()], ['r1', 'r2', 'r10'])
    assert.deepEqual(counted, Array(3).fill('explore_script_persisted'))

    const args = { prove: 'bola', from: 'r2', dryRun: false, json: false, parentReceiptIds: [] }
    const a = args as unknown as Parameters<typeof proveScriptSourceOf>[0]
    assert.deepEqual(proveScriptSourceOf(a, undefined, scratch.exploreScripts), { script: 'S2' })
    const missing = proveScriptSourceOf({ ...a, from: 'r9' }, undefined, scratch.exploreScripts)
    assert.ok(
      'usage' in missing && /available: r1 r2 r10/.test(missing.usage),
      JSON.stringify(missing),
    )
    assert.equal(scratch.exploreScripts.get('../r1'), undefined, 'malformed id never reads a path')
    assert.equal(scratch.exploreScripts.get('r01'), undefined, 'non-canonical id')
    assert.throws(
      () => scratch.stageExploreScript('r0', 'x', () => {}),
      /malformed explore script id/,
    )
  })

  it('fails closed on a planted symlink script or a non-directory exchanges path', () => {
    const root = tmp()
    const scratch = new WorkerScratch(root, undefined)
    mkdirSync(join(root, 'exchanges'))
    const secret = join(tmp(), 'host-secret')
    writeFileSync(secret, 'HOST')
    symlinkSync(secret, join(root, 'exchanges', 'r3.js'))
    assert.throws(() => scratch.exploreScripts.get('r3'), /not a regular file/)

    const other = tmp()
    writeFileSync(join(other, 'exchanges'), 'file')
    assert.throws(() => new WorkerScratch(other, undefined).stageExploreScript('r1', 'x', () => {}))
  })
})
