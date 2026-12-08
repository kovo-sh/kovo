/**
 * Durable arena transcripts keep tool-call-only assistant turns: an assistant turn with empty prose and non-empty
 * tool calls must persist one SQLite row carrying the tool names and real (redacted) arguments, paired with their
 * results — never silently dropped, never `arguments: {}`.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readdirSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { DatabaseSync } from 'node:sqlite'
import { after, describe, it } from 'node:test'
import { createArenaTranscriptSink } from '../scripts/lib/arena-cell-runtime.ts'
import { toolCallTranscriptMetadata } from '../src/server/engine/coding-swarm/transcript-tool-calls.ts'

const roots: string[] = []
after(() => roots.forEach(d => rmSync(d, { recursive: true, force: true })))

type Block = { type: string; name?: string; arguments?: Record<string, unknown>; text?: string }
type Msg = { role: string; content: Block[]; toolName?: string; isError?: boolean }

function readRows(dir: string): Msg[][] {
  const sessions = join(dir, 'agent-sessions')
  const files = readdirSync(sessions).filter(f => f.endsWith('.sqlite'))
  assert.equal(files.length, 1)
  const db = new DatabaseSync(join(sessions, files[0]!), { readOnly: true })
  try {
    const rows = db.prepare('SELECT record FROM entries ORDER BY commit_seq').all() as {
      record: string
    }[]
    return rows
      .map(r => JSON.parse(r.record) as { kind?: string; model?: Msg[] })
      .filter(r => r.kind === 'v9.option7.turn' && Array.isArray(r.model))
      .map(r => r.model!)
  } finally {
    db.close()
  }
}

const SECRET = 'tok-arena-member-0123456789'

describe('arena durable transcript: tool-call-only assistant turns', () => {
  it('persists empty-prose assistant tool calls with names + arguments, paired with results', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-toolcall-'))
    roots.push(dir)
    const sink = createArenaTranscriptSink({
      directory: dir,
      cellId: 'cell-1',
      secrets: [{ value: SECRET, placeholder: '[REDACTED:member]' }],
    })
    const assistant = {
      role: 'assistant' as const,
      content: '',
      tool_calls: [
        {
          id: 'c1',
          type: 'function' as const,
          function: { name: 'bash', arguments: JSON.stringify({ command: 'ls src' }) },
        },
        {
          id: 'c2',
          type: 'function' as const,
          function: {
            name: 'http_request',
            arguments: JSON.stringify({ path: '/api/items', token: SECRET }),
          },
        },
        { id: 'c3', type: 'function' as const, function: { name: 'bash', arguments: 'not-json' } },
      ],
    }
    await sink.recordTurn({ sessionId: 's', turnIndex: 0, role: 'user', content: 'plan' })
    await sink.recordTurn({
      sessionId: 's',
      turnIndex: 1,
      role: 'assistant',
      content: assistant.content,
      metadata: { model: 'm', ...toolCallTranscriptMetadata(assistant) },
    })
    // Results arrive out of order and are matched by call id.
    for (const [i, id, name] of [
      [2, 'c2', 'http_request'],
      [3, 'c1', 'bash'],
    ] as const) {
      await sink.recordTurn({
        sessionId: 's',
        turnIndex: i,
        role: 'tool',
        toolName: name,
        content: `result-${id}`,
        metadata: toolCallTranscriptMetadata({ tool_call_id: id }),
      })
    }
    // c3 never gets a result: the next turn settles it as not recorded (never a fabricated success).
    await sink.recordTurn({ sessionId: 's', turnIndex: 4, role: 'assistant', content: 'done' })
    await sink.close()

    assert.deepEqual(sink.errors(), [])
    assert.equal(sink.durableTurns(), 3)
    const rows = readRows(dir)
    assert.equal(rows.length, 3)
    const turn = rows[1]!
    const calls = turn[0]!.content.filter(b => b.type === 'toolCall')
    assert.deepEqual(
      calls.map(c => c.name),
      ['bash', 'http_request', 'bash'],
    )
    assert.deepEqual(calls[0]!.arguments, { command: 'ls src' })
    assert.equal(calls[1]!.arguments?.path, '/api/items')
    assert.notEqual(calls[1]!.arguments?.token, SECRET)
    assert.deepEqual(calls[2]!.arguments, { malformedArguments: 'not-json' })
    const results = turn.slice(1)
    assert.deepEqual(
      results.map(r => r.content[0]!.text),
      ['result-c1', 'result-c2', JSON.stringify({ ok: false, error: 'TOOL_RESULT_NOT_RECORDED' })],
    )
    assert.equal(results[2]!.isError, true)
    assert.ok(!JSON.stringify(rows).includes(SECRET))
  })

  it('flush settles a pending tool-call turn so it is never lost', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-arena-toolcall-'))
    roots.push(dir)
    const sink = createArenaTranscriptSink({ directory: dir, cellId: 'cell-2', secrets: [] })
    await sink.recordTurn({
      sessionId: 's',
      turnIndex: 0,
      role: 'assistant',
      content: '',
      metadata: toolCallTranscriptMetadata({
        tool_calls: [{ id: 'x', function: { name: 'grep', arguments: '{"q":"a"}' } }],
      }),
    })
    await sink.flush()
    assert.equal(sink.durableTurns(), 1)
    await sink.close()
    const [row] = readRows(dir)
    const call = row![0]!.content.find(b => b.type === 'toolCall')
    assert.equal(call?.name, 'grep')
    assert.deepEqual(call?.arguments, { q: 'a' })
  })
})
