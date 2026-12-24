/**
 * Strict cassette replay (scripts/lib/synth-llm/replay-policies.ts `replayCassettePolicy`): a recorded text-only reply
 * (`toolCalls: []`) to a tool-bearing turn cannot be replayed on the tool wire — playback answers it with a scripted
 * terminal settle call instead. That is a divergence: even when it is the last recorded turn (nothing left unserved),
 * the replay must count it as unmatched, never pass as exact. Real Synth-LLM `/v1/responses` wire over loopback.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { createCassetteRecorder } from '../src/server/engine/cassette.ts'
import { replayCassettePolicy } from '../scripts/lib/synth-llm/replay-policies.ts'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import { parseResponsesRequest } from '../scripts/lib/synth-llm/world-tracker.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-replay-text-only-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const ORIGIN = 'http://127.0.0.1:41002'
const HTTP_TOOL = { type: 'function', name: 'http_send', parameters: { type: 'object' } }
const turn = (input: unknown[]) => ({ input, tools: [HTTP_TOOL] })

function keyOf(body: Record<string, unknown>) {
  const view = parseResponsesRequest({ body, keyOrigins: [ORIGIN] })
  return { hash: view.sessionKey.split(':').at(-1)!, turnIndex: view.conversationTurn + 1 }
}

async function post(base: string, body: Record<string, unknown>) {
  const res = await fetch(`${base}/responses`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'kovo-synth', ...body }),
  })
  assert.equal(res.status, 200)
  return (await res.json()) as { output: Array<{ type: string; name?: string }> }
}

test('a recorded text-only reply to a tool-bearing last turn counts as unmatched, so replay is not exact', async () => {
  const path = join(dir, 'cell.jsonl')
  const recorder = createCassetteRecorder(path, {
    knownOrigins: [ORIGIN],
    manifest: { app: 'app-a' },
  })
  const kickoff = { role: 'user', content: `scan ${ORIGIN}/` }
  const k1 = keyOf(turn([kickoff]))
  recorder.recordWireTurn(
    { messages: [] },
    {
      assetKey: k1.hash,
      turnIndex: k1.turnIndex,
      text: '',
      toolCalls: [{ name: 'http_send', arguments: { origin: ORIGIN } }],
      stopReason: 'tool_calls',
    },
  )
  const second = [
    kickoff,
    { type: 'function_call', call_id: 'c1', name: 'http_send', arguments: '{}' },
    { type: 'function_call_output', call_id: 'c1', output: '{"status":200}' },
  ]
  const k2 = keyOf(turn(second))
  // The model answered the tool-bearing turn with text only: the recording carries no tool call for it.
  recorder.recordWireTurn(
    { messages: [] },
    {
      assetKey: k2.hash,
      turnIndex: k2.turnIndex,
      text: 'all done',
      toolCalls: [],
      stopReason: 'stop',
    },
  )

  const synth = await createSynthLlmServer()
  try {
    const policy = replayCassettePolicy(path, [ORIGIN])
    synth.registerSession('cell', { policy, seed: 1, keyOrigins: [ORIGIN] })
    const base = synth.baseUrlFor('cell')
    const r1 = await post(base, turn([kickoff]))
    assert.deepEqual(
      r1.output.filter(i => i.type === 'function_call').map(i => i.name),
      ['http_send'],
    )
    assert.deepEqual(policy.divergence(), { unmatched: 0, outOfOrder: 0, droppedCalls: 0 })
    await post(base, turn(second))
    assert.equal(policy.remaining(), 0, 'the text-only entry was claimed: nothing left unserved')
    assert.deepEqual(
      policy.divergence(),
      { unmatched: 1, outOfOrder: 0, droppedCalls: 0 },
      'the scripted settle served in its place is a divergence, never an exact replay',
    )
  } finally {
    await synth.close()
  }
})
