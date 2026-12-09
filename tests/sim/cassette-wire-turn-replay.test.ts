/**
 * Provider-wire cassette turns (`createCassetteRecorder().recordWireTurn`, used by `scripts/lib/arena-cassette.mts`)
 * replay over the real Synth-LLM `/v1/responses` wire through the ONE shared recorder + `replayCassettePolicy`:
 *   - wire turns get the same `redact()` + `<origin:k>` + `<exchange:last>` scrub as Option 7 turns (no recorder drift);
 *   - the prefix session key is loopback-port independent (`keyOrigins`), so a recording replays on a new port;
 *   - a virtualized shell surface still receives the recorded raw `bash` call; a tool-less request gets its recorded
 *     `#text` turn.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import {
  CASSETTE_TEXT_KEY_SUFFIX,
  createCassetteRecorder,
  hasSecretLeak,
  loadCassetteFile,
} from '../../src/server/engine/cassette.ts'
import { replayCassettePolicy } from '../../scripts/lib/synth-llm/replay-policies.ts'
import { createSynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import { parseResponsesRequest } from '../../scripts/lib/synth-llm/world-tracker.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-wire-cassette-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const REC_ORIGIN = 'http://127.0.0.1:41001'
const LIVE_ORIGIN = 'http://127.0.0.1:59001'
const BASH_TOOL = {
  type: 'function',
  name: 'bash',
  parameters: {
    type: 'object',
    properties: { command: { type: 'string' } },
    required: ['command'],
  },
}
const HTTP_TOOL = { type: 'function', name: 'http_send', parameters: { type: 'object' } }
const kickoff = (origin: string) => ({ role: 'user', content: `scan ${origin}/` })

function keyOf(body: Record<string, unknown>, origins: readonly string[]) {
  const view = parseResponsesRequest({ body, keyOrigins: origins })
  return { hash: view.sessionKey.split(':').at(-1)!, turnIndex: view.conversationTurn + 1 }
}

type WireOutput = {
  output: Array<{
    type: string
    name?: string
    arguments?: string
    content?: Array<{ text?: string }>
  }>
}
async function post(base: string, body: Record<string, unknown>): Promise<WireOutput> {
  const res = await fetch(`${base}/responses`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ model: 'kovo-synth', ...body }),
  })
  return (await res.json()) as WireOutput
}

test('wire turns share the Option 7 scrub and replay port-independently over the SSE wire', async () => {
  const path = join(dir, 'cell.jsonl')
  const persona = 'tok-wire-persona-0001'
  const recorder = createCassetteRecorder(path, {
    knownOrigins: [REC_ORIGIN],
    secrets: [{ value: persona, placeholder: '[secret:persona]' }],
    manifest: { app: 'wire-app', mode: 'wire-engine' },
  })
  // Turn 1 (shell surface): a raw `bash` call naming the recording origin.
  const t1 = { input: [kickoff(REC_ORIGIN)], tools: [BASH_TOOL] }
  const k1 = keyOf(t1, [REC_ORIGIN])
  recorder.recordWireTurn(
    { messages: [] },
    {
      assetKey: k1.hash,
      turnIndex: k1.turnIndex,
      text: '',
      toolCalls: [
        { name: 'bash', arguments: { command: `curl -H 'x-t: ${persona}' ${REC_ORIGIN}/api` } },
      ],
      stopReason: 'tool_calls',
    },
  )
  // Turn 2 (http tools): the prior tool result carried an ephemeral exchange id the reply references.
  const t2 = { input: [kickoff(REC_ORIGIN)], tools: [HTTP_TOOL] }
  const k2 = keyOf(t2, [REC_ORIGIN])
  recorder.recordWireTurn(
    { messages: [{ role: 'tool', content: JSON.stringify({ exchangeId: 'ex-wire-777' }) }] },
    {
      assetKey: k2.hash,
      turnIndex: k2.turnIndex,
      text: '',
      toolCalls: [
        { name: 'http_send', arguments: { replayOf: 'ex-wire-777', origin: REC_ORIGIN } },
      ],
      stopReason: 'tool_calls',
    },
  )
  // Turn 3 (tool-less): a plain text reply.
  const t3 = { input: [kickoff(REC_ORIGIN)] }
  const k3 = keyOf(t3, [REC_ORIGIN])
  recorder.recordWireTurn(
    { messages: [] },
    {
      assetKey: `${k3.hash}${CASSETTE_TEXT_KEY_SUFFIX}`,
      turnIndex: k3.turnIndex,
      text: `summary for ${REC_ORIGIN}`,
      toolCalls: [],
      stopReason: 'stop',
    },
  )

  const raw = readFileSync(path, 'utf8')
  assert.equal(loadCassetteFile(path).manifest?.app, 'wire-app')
  assert.equal(raw.includes('41001'), false, 'recording origin normalized to <origin:0>')
  assert.equal(
    raw.includes('ex-wire-777'),
    false,
    'ephemeral exchange id normalized (same as recordTurn)',
  )
  assert.match(raw, /<exchange:last>/)
  assert.equal(raw.includes(persona), false, 'named secret scrubbed')
  assert.equal(hasSecretLeak(raw), false)

  const synth = await createSynthLlmServer()
  try {
    const policy = replayCassettePolicy(path, [LIVE_ORIGIN])
    synth.registerSession('wire', { policy, seed: 1, keyOrigins: [LIVE_ORIGIN] })
    const base = synth.baseUrlFor('wire')

    const r1 = await post(base, { input: [kickoff(LIVE_ORIGIN)], tools: [BASH_TOOL] })
    const c1 = r1.output.filter(i => i.type === 'function_call')
    assert.deepEqual(
      c1.map(c => c.name),
      ['bash'],
      'raw shell call passes through the virtualized surface',
    )
    const cmd = (JSON.parse(c1[0]!.arguments!) as { command: string }).command
    assert.ok(cmd.includes(`${LIVE_ORIGIN}/api`), 'replay on a new port binds <origin:0>')

    const r2 = await post(base, {
      input: [
        kickoff(LIVE_ORIGIN),
        { type: 'function_call', call_id: 'c1', name: 'http_send', arguments: '{}' },
        {
          type: 'function_call_output',
          call_id: 'c1',
          output: JSON.stringify({ exchangeId: 'ex-live-1' }),
        },
      ],
      tools: [HTTP_TOOL],
    })
    const a2 = JSON.parse(r2.output.find(i => i.type === 'function_call')!.arguments!) as Record<
      string,
      unknown
    >
    assert.equal(a2.replayOf, 'ex-live-1', '<exchange:last> binds the live exchange')
    assert.equal(a2.origin, LIVE_ORIGIN)

    const r3 = await post(base, { input: [kickoff(LIVE_ORIGIN)] })
    const text = JSON.stringify(r3.output)
    assert.ok(
      text.includes(`summary for ${LIVE_ORIGIN}`),
      'tool-less request served its recorded #text turn',
    )
    assert.equal(policy.remaining(), 0)
  } finally {
    await synth.close()
  }
})
