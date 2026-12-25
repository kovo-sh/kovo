/**
 * A swarm run recorded through the production path (`KOVO_LLM_CASSETTE_RECORD` -> `createV9TurnDriver` ->
 * `createSeamLlmPort`) replays exactly: 0-based conversation turns become 1-based `turnIndex` values, and every
 * conversation owns its own asset key although all of them share the driver asset `coding-swarm`.
 */
import assert from 'node:assert/strict'
import { randomUUID } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import { replayCassettePolicy } from '../../scripts/lib/synth-llm/replay-policies.ts'
import type { SynthPolicy } from '../../scripts/lib/synth-llm/policies.ts'
import { createSynthLlmServer } from '../../scripts/lib/synth-llm/server.ts'
import { loadCassetteFile } from '../../src/server/engine/cassette.ts'
import { createSeamLlmPort } from '../../src/server/engine/coding-swarm/seam-llm-port.ts'
import type {
  SwarmLlmMessage,
  SwarmLlmToolDef,
} from '../../src/server/engine/coding-swarm/swarm-llm-types.ts'
import { createSynthTurnDriver } from '../helpers/synth-turn-driver.ts'
import { withEnv } from '../helpers/with-env.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-swarm-cassette-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const BASH: SwarmLlmToolDef = {
  type: 'function',
  function: {
    name: 'bash',
    description: 'Run a shell command.',
    parameters: {
      type: 'object',
      properties: { command: { type: 'string' } },
      required: ['command'],
    },
  },
}
/** The last id is long enough that the wire session key carries its digest form. */
const CONVERSATIONS = ['coordinator', 'w1', 'w1.r1', 'attorney.lead-0123456789-abcdef']
const NO_DIVERGENCE = { unmatched: 0, outOfOrder: 0, droppedCalls: 0 }
const bashTurn = (command: string) => ({
  kind: 'tool_calls' as const,
  calls: [{ name: 'bash', arguments: { command } }],
  label: command,
})

/** Serve turns 0 and 1 of every conversation (in `order`, interleaved); returns each conversation's commands. */
async function driveSwarm(policy: SynthPolicy, order: readonly string[], recordPath?: string) {
  const synth = await createSynthLlmServer()
  using _env = withEnv({
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_LLM_CASSETTE_PLAYBACK: undefined,
    KOVO_LLM_CASSETTE_RECORD: recordPath,
  })
  try {
    synth.registerSession('swarm', { policy, seed: 1 })
    const { driver } = createSynthTurnDriver({
      runId: randomUUID(),
      server: synth,
      sessions: [{ sid: 'swarm' }],
    })
    const port = createSeamLlmPort(
      { turnDriver: driver, model: 'kovo-synth', contextWindow: 128_000 },
      () => undefined,
    )
    const histories = new Map<string, SwarmLlmMessage[]>()
    const commands: Record<string, string[]> = {}
    for (const turn of [0, 1]) {
      for (const id of order) {
        const messages = histories.get(id) ?? [
          { role: 'system', content: 'You are a QA worker.' },
          { role: 'user', content: `Work as ${id}.` },
        ]
        histories.set(id, messages)
        const res = await port.complete({
          messages: [...messages],
          tools: [BASH],
          conversation: { id, turn },
        })
        messages.push({ role: 'assistant', content: res.text, tool_calls: res.toolCalls })
        for (const call of res.toolCalls) {
          const args = JSON.parse(call.function.arguments) as { command: string }
          ;(commands[id] ??= []).push(args.command)
          messages.push({ role: 'tool', content: 'ok', tool_call_id: call.id })
        }
      }
    }
    return commands
  } finally {
    await synth.close()
  }
}

test('a recorded swarm run loads and replays every conversation without divergence', async () => {
  const path = join(dir, 'swarm.jsonl')
  let served = 0
  const live: SynthPolicy = { id: 'scripted', plan: () => bashTurn(`echo live-${++served}`) }
  const recorded = await driveSwarm(live, CONVERSATIONS, path)
  assert.equal(served, CONVERSATIONS.length * 2)

  const { entries } = loadCassetteFile(path)
  assert.deepEqual(
    entries.map(e => e.turnIndex),
    [...CONVERSATIONS.map(() => 1), ...CONVERSATIONS.map(() => 2)],
  )
  assert.equal(new Set(entries.map(e => e.assetKey)).size, CONVERSATIONS.length)

  // Another run id and another arrival order: each conversation still gets exactly its own recorded turns.
  const policy = replayCassettePolicy(path, [])
  const replayed = await driveSwarm(policy, [...CONVERSATIONS].reverse())
  assert.deepEqual(replayed, recorded)
  assert.deepEqual(policy.divergence(), NO_DIVERGENCE)
  assert.equal(policy.remaining(), 0)
})

test('an existing cassette keyed by the bare driver asset still replays to one conversation', async () => {
  const path = join(dir, 'bare-asset.jsonl')
  const entry = (turnIndex: number) => ({
    seq: turnIndex,
    callKind: 'turn',
    assetKey: 'coding-swarm',
    turnIndex,
    text: '',
    toolCalls: [{ name: 'bash', arguments: { command: `echo old-${turnIndex}` } }],
    stopReason: 'toolUse',
  })
  const lines = [{ format: 'kovo-v9-cassette-v1', mode: 'v9-option7' }, entry(1), entry(2)]
  writeFileSync(path, lines.map(l => `${JSON.stringify(l)}\n`).join(''))
  const policy = replayCassettePolicy(path, [])
  assert.deepEqual(await driveSwarm(policy, ['coordinator']), {
    coordinator: ['echo old-1', 'echo old-2'],
  })
  assert.deepEqual(policy.divergence(), NO_DIVERGENCE)
})
