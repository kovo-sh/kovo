/**
 * CAS-1 / CAS-2 / $-1 strict cassette replay (`< 5s`, 127.0.0.1 Synth-LLM loopback, real `/v1/responses` wire):
 *   - `replayCassettePolicy` counts every silent divergence (`unmatched`, `outOfOrder`, `droppedCalls`);
 *   - the first session claiming a recorded asset key owns it, so a parallel worker never steals its turns;
 *   - a recorded usage frame is served as the reply's wire usage (playback exercises real cost math);
 *   - the arena cell fails closed with `cassette_replay_diverged` and restores `KOVO_ALLOW_LOCAL_MODEL` on teardown.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import {
  ArenaCassetteError,
  CASSETTE_REPLAY_DIVERGED,
  openArenaCellCassette,
} from '../scripts/lib/arena-cassette.mts'
import { replayCassettePolicy } from '../scripts/lib/synth-llm/replay-policies.ts'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import type { ReplayLlmTelemetry } from '../scripts/lib/warm-farm-llm-replay.ts'

const dir = mkdtempSync(join(tmpdir(), 'kovo-replay-divergence-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const HTTP_TOOL = { type: 'function', name: 'http_send', parameters: { type: 'object' } }
const LOCAL_MODEL_ENV = 'KOVO_ALLOW_LOCAL_MODEL'

interface WireReply {
  readonly output: ReadonlyArray<{ readonly type: string; readonly name?: string }>
  readonly usage?: { readonly input_tokens?: number; readonly output_tokens?: number }
}

function writeCassette(name: string, entries: readonly Record<string, unknown>[]): string {
  const path = join(dir, name)
  const lines = [{ format: 'kovo-v9-cassette-v1' }, ...entries].map(e => JSON.stringify(e))
  writeFileSync(path, `${lines.join('\n')}\n`)
  return path
}

const turn = (
  seq: number,
  assetKey: string,
  turnIndex: number,
  toolNames: readonly string[],
  extra = {},
) => ({
  seq,
  callKind: 'turn',
  assetKey,
  turnIndex,
  text: '',
  toolCalls: toolNames.map(name => ({ name, arguments: { path: `/items/${seq}` } })),
  stopReason: 'tool_calls',
  ...extra,
})

async function withReplay<T>(
  path: string,
  fn: (post: (key: string) => Promise<WireReply>) => Promise<T>,
) {
  const synth = await createSynthLlmServer()
  const policy = replayCassettePolicy(path, [])
  synth.registerSession('replay', { policy, seed: 1 })
  const base = synth.baseUrlFor('replay')
  const post = async (key: string): Promise<WireReply> => {
    const res = await fetch(`${base}/responses`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({
        model: 'kovo-synth',
        prompt_cache_key: key,
        input: [{ role: 'user', content: 'Go.' }],
        tools: [HTTP_TOOL],
      }),
    })
    return (await res.json()) as WireReply
  }
  try {
    return { result: await fn(post), policy }
  } finally {
    await synth.close()
  }
}

const calls = (r: WireReply): string[] =>
  r.output.filter(i => i.type === 'function_call').map(i => i.name ?? '')

test('a faithful replay reports zero divergence and serves the recorded usage frame', async () => {
  const path = writeCassette('faithful.jsonl', [
    turn(1, 'asset_a', 1, ['http_send'], {
      usage: { inputTokens: 1234, outputTokens: 56, cachedInputTokens: 200 },
    }),
  ])
  const { result, policy } = await withReplay(path, post => post('kovo:run1:v9:asset_a:b1'))
  assert.deepEqual(calls(result), ['http_send'])
  assert.equal(
    result.usage?.input_tokens,
    1234,
    'recorded input tokens reach the SSE/JSON usage frame',
  )
  assert.equal(result.usage?.output_tokens, 56)
  assert.deepEqual(policy.divergence(), { unmatched: 0, outOfOrder: 0, droppedCalls: 0 })
})

test('unmatched, out-of-order, and dropped recorded calls are all counted', async () => {
  const path = writeCassette('diverged.jsonl', [
    // Recorded at turn 3, served for turn 1: out of order.
    turn(1, 'asset_late', 3, ['http_send']),
    // One recorded tool the request no longer offers: dropped.
    turn(2, 'asset_drop', 1, ['http_send', 'retired_tool']),
  ])
  const { policy } = await withReplay(path, async post => {
    assert.deepEqual(calls(await post('kovo:run1:v9:asset_late:b1')), ['http_send'])
    assert.deepEqual(calls(await post('kovo:run1:v9:asset_drop:b1')), ['http_send'])
    await post('kovo:run1:v9:asset_unknown:b1')
  })
  assert.deepEqual(policy.divergence(), { unmatched: 1, outOfOrder: 1, droppedCalls: 1 })
})

test('the first session to claim a recorded asset key owns it: a sibling worker never steals its turns', async () => {
  const path = writeCassette('owned.jsonl', [
    turn(1, 'swarm', 1, ['http_send']),
    turn(2, 'swarm', 2, ['http_send']),
  ])
  const { policy } = await withReplay(path, async post => {
    assert.deepEqual(calls(await post('kovo:run1:v9:swarm:w1')), ['http_send'])
    // Worker 2 shares the `swarm` segment but is not the recording's owner: it gets nothing.
    assert.deepEqual(calls(await post('kovo:run1:v9:swarm:w2')), [])
  })
  assert.equal(policy.remaining(), 1, "worker 1's turn-2 entry is still unclaimed")
  assert.equal(policy.divergence().unmatched, 1)
})

const telemetry = (over: Partial<ReplayLlmTelemetry> = {}): ReplayLlmTelemetry => ({
  served: 1,
  remaining: 0,
  sseStreamsCompleted: 1,
  secretLeaksDetected: 0,
  unmatched: 0,
  outOfOrder: 0,
  droppedCalls: 0,
  ...over,
})

async function openPlayback(env: Record<string, string | undefined>, wire: ReplayLlmTelemetry) {
  const cassetteDir = mkdtempSync(join(dir, 'cell-'))
  writeFileSync(join(cassetteDir, 'minimal__app.jsonl'), '')
  return openArenaCellCassette({
    mode: 'playback',
    dir: cassetteDir,
    engineId: 'minimal',
    target: 'app',
    origins: ['http://127.0.0.1:1'],
    env,
    startReplay: async () => ({
      endpoint: 'http://127.0.0.1:1',
      dataDir: cassetteDir,
      telemetry: () => wire,
      close: async () => {},
    }),
  })
}

test('the arena cell fails closed with cassette_replay_diverged on any divergence', async () => {
  for (const over of [{ unmatched: 1 }, { outOfOrder: 2 }, { droppedCalls: 1 }]) {
    const cell = await openPlayback({}, telemetry(over))
    await cell.close()
    assert.throws(
      () => cell.finalSummary(),
      (err: unknown) => err instanceof ArenaCassetteError && err.code === CASSETTE_REPLAY_DIVERGED,
    )
  }
  const clean = await openPlayback({}, telemetry())
  await clean.close()
  assert.deepEqual(clean.finalSummary().cassetteTelemetry, telemetry())
})

test('playback scopes the loopback-model opt-in to the cell and restores the prior env on close', async () => {
  const unset: Record<string, string | undefined> = {}
  const cell = await openPlayback(unset, telemetry())
  assert.equal(
    unset[LOCAL_MODEL_ENV],
    '1',
    'the replay profile needs the loopback opt-in while the cell runs',
  )
  await cell.close()
  assert.equal(Object.hasOwn(unset, LOCAL_MODEL_ENV), false, 'an unset opt-in is deleted again')

  const prior: Record<string, string | undefined> = { [LOCAL_MODEL_ENV]: '0' }
  const cell2 = await openPlayback(prior, telemetry())
  await cell2.close()
  assert.equal(prior[LOCAL_MODEL_ENV], '0', "the operator's prior value is restored")

  const failed: Record<string, string | undefined> = {}
  const cassetteDir = mkdtempSync(join(dir, 'cell-fail-'))
  writeFileSync(join(cassetteDir, 'minimal__app.jsonl'), '')
  await assert.rejects(
    openArenaCellCassette({
      mode: 'playback',
      dir: cassetteDir,
      engineId: 'minimal',
      target: 'app',
      origins: [],
      env: failed,
      startReplay: async () => {
        throw new Error('listener failed to boot')
      },
    }),
    /listener failed to boot/,
  )
  assert.equal(Object.hasOwn(failed, LOCAL_MODEL_ENV), false, 'a failed start restores the env too')
})
