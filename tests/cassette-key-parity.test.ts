/**
 * CAS-3 cassette key parity (`< 5s`, 127.0.0.1 Synth-LLM loopback): the live Option 7 driver records each turn keyed by
 * the asset segment of its OWN wire session key (`v9SessionKeyParts`, shared with `v9SessionKey`), so a turn whose
 * session key was compacted (long run / asset ids) or whose asset id carries `:` still replays over the SSE wire
 * through `replayCassettePolicy`. Every recording truncates to a fresh manifest (never appended to a prior run), and a
 * recorder refusal is counted on `cassette.record_dropped` instead of being silently swallowed.
 */
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, test } from 'node:test'
import {
  CASSETTE_TEXT_KEY_SUFFIX,
  createCassetteRecorder,
  loadCassetteFile,
  sessionKeyHasSegment,
} from '../src/server/engine/cassette.ts'
import { CASSETTE_RECORD_DROPPED_COUNTER } from '../src/server/engine/live-turn-driver.ts'
import { v9SessionKey, v9SessionKeyParts } from '../src/server/engine/v9-session-key.ts'
import { runAllRunDisposers } from '../src/server/run-disposers.ts'
import type { Option7TurnRequest } from '../src/server/engine/engine-contracts.ts'
import { replayCassettePolicy } from '../scripts/lib/synth-llm/replay-policies.ts'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import type { SynthPolicy } from '../scripts/lib/synth-llm/policies.ts'
import { stripRunId } from '../scripts/lib/synth-llm/world-tracker.ts'
import { createSynthTurnDriver } from './helpers/synth-turn-driver.ts'

process.env.KOVO_ALLOW_LOCAL_MODEL = '1'
const RECORD_ENV = 'KOVO_LLM_CASSETTE_RECORD'
const dir = mkdtempSync(join(tmpdir(), 'kovo-cassette-key-parity-'))
after(() => rmSync(dir, { recursive: true, force: true }))

const LONG_RUN = `run-${'r'.repeat(40)}`
const LONG_ASSET = `asset_${'compacted_segment_'.repeat(3)}`

function req(
  assetId: string,
  branchId: string,
  toolNames: readonly string[] = [],
): Option7TurnRequest {
  return {
    asset: { assetId, title: assetId, score: 50, routes: [], invariants: [], signals: [] } as never,
    branchId,
    turn: 1,
    toolNames,
    messages: [
      { role: 'system', content: 'Verify the contract.' },
      { role: 'user', content: 'Go.' },
    ],
  } as Option7TurnRequest
}

/** The live recording's "provider": a plain-text reply (tool-less turn) or one raw `bash` call (shell surface). */
const livePolicy = (text: string): SynthPolicy => ({
  id: 'scripted',
  plan: view =>
    view.wireToolNames.includes('bash')
      ? {
          kind: 'tool_calls',
          calls: [{ name: 'bash', arguments: { command: `echo ${text}` } }],
          label: 'live',
        }
      : { kind: 'text', text, label: 'live' },
})

async function withRecordPath<T>(path: string, fn: () => Promise<T>): Promise<T> {
  process.env[RECORD_ENV] = path
  try {
    return await fn()
  } finally {
    delete process.env[RECORD_ENV]
  }
}

test('the shared helper reports the asset segment exactly as it appears in the (compacted) wire key', () => {
  const short = v9SessionKeyParts('run_x', 'asset_a', 'b1')
  assert.deepEqual(short, { key: 'kovo:run_x:v9:asset_a:b1', assetSegment: 'asset_a' })
  const compacted = v9SessionKeyParts(LONG_RUN, LONG_ASSET, 'hunter-1')
  assert.equal(compacted.key, v9SessionKey(LONG_RUN, LONG_ASSET, 'hunter-1'))
  assert.ok(compacted.key.length <= 48)
  assert.notEqual(compacted.assetSegment, LONG_ASSET, 'the over-long asset collapses to a digest')
  assert.equal(sessionKeyHasSegment(stripRunId(compacted.key), compacted.assetSegment), true)
  assert.equal(
    sessionKeyHasSegment(stripRunId(compacted.key), LONG_ASSET),
    false,
    'the raw id is not on the wire',
  )
  // A colon-bearing asset id spans several `:` segments and still matches as one delimited run.
  assert.equal(sessionKeyHasSegment('v9:route:items:b1', 'route:items'), true)
  assert.equal(sessionKeyHasSegment('v9:route:items2:b1', 'route:items'), false)
})

for (const surface of [
  { name: 'tool-less', toolNames: [] as string[] },
  { name: 'bash', toolNames: ['bash'] },
]) {
  test(`a compacted-key ${surface.name} live recording replays over the SSE wire with zero divergence`, async () => {
    const path = join(dir, `compacted-${surface.name}.jsonl`)
    writeFileSync(
      path,
      '{"seq":99,"callKind":"turn","assetKey":"stale","turnIndex":1,"toolCalls":[]}\n',
    )
    const turn = req(LONG_ASSET, 'hunter-1', surface.toolNames)
    const live = await createSynthLlmServer()
    const replay = await createSynthLlmServer()
    try {
      live.registerSession('live', { policy: livePolicy('recorded-reply'), seed: 1 })
      const recorded = await withRecordPath(path, async () => {
        const d = createSynthTurnDriver({
          runId: LONG_RUN,
          server: live,
          sessions: [{ sid: 'live' }],
        })
        return { actions: await d.driver(turn), metrics: d.metrics }
      })
      assert.equal(recorded.actions.length, 1)
      assert.equal(recorded.metrics.traceCounters?.[CASSETTE_RECORD_DROPPED_COUNTER], undefined)
      runAllRunDisposers(LONG_RUN)

      const parsed = loadCassetteFile(path)
      assert.equal(parsed.manifest?.mode, 'v9-option7', 'every run truncates to a fresh manifest')
      const segment = v9SessionKeyParts(LONG_RUN, LONG_ASSET, 'hunter-1').assetSegment
      const suffix = surface.toolNames.length === 0 ? CASSETTE_TEXT_KEY_SUFFIX : ''
      assert.deepEqual(
        parsed.entries.map(e => e.assetKey),
        [`${segment}${suffix}`],
      )

      const policy = replayCassettePolicy(path, [])
      replay.registerSession('replay', { policy, seed: 1 })
      const { driver } = createSynthTurnDriver({
        runId: LONG_RUN,
        server: replay,
        sessions: [{ sid: 'replay' }],
      })
      const replayed = await driver(turn)
      assert.deepEqual(replayed, recorded.actions, 'playback reproduces the recorded turn')
      assert.equal(policy.served(), 1)
      assert.equal(policy.remaining(), 0)
      assert.deepEqual(policy.divergence(), { unmatched: 0, outOfOrder: 0, droppedCalls: 0 })
    } finally {
      runAllRunDisposers(LONG_RUN)
      await live.close()
      await replay.close()
    }
  })
}

test('a recorder refusal is counted on cassette.record_dropped and never disrupts the live turn', async () => {
  const path = join(dir, 'refused.jsonl')
  const runId = 'run-record-dropped'
  const live = await createSynthLlmServer()
  try {
    // A 48-hex token is unredactable secret material: the recorder refuses to persist the turn.
    live.registerSession('live', { policy: livePolicy('ab'.repeat(24)), seed: 1 })
    const { actions, metrics } = await withRecordPath(path, async () => {
      const d = createSynthTurnDriver({ runId, server: live, sessions: [{ sid: 'live' }] })
      return { actions: await d.driver(req('asset_a', 'b1')), metrics: d.metrics }
    })
    assert.equal(actions[0]?.tool, 'complete', 'the live turn is still served')
    assert.equal(metrics.traceCounters?.[CASSETTE_RECORD_DROPPED_COUNTER], 1)
    assert.equal(loadCassetteFile(path).entries.length, 0)
    assert.equal(readFileSync(path, 'utf8').includes('abab'), false)
  } finally {
    runAllRunDisposers(runId)
    await live.close()
  }
})

test('a second recorder on the same path starts a fresh file (never appends to a prior run)', () => {
  const path = join(dir, 'fresh.jsonl')
  for (const app of ['first', 'second']) {
    const recorder = createCassetteRecorder(path, { manifest: { app } })
    recorder.recordWireTurn(
      { messages: [] },
      { assetKey: app, turnIndex: 1, text: app, toolCalls: [], stopReason: 'stop' },
    )
  }
  const parsed = loadCassetteFile(path)
  assert.equal(parsed.manifest?.app, 'second')
  assert.deepEqual(
    parsed.entries.map(e => e.assetKey),
    ['second'],
  )
})
