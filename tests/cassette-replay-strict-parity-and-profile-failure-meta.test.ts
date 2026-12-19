/**
 * Cassette replay strict-parity + profile-failure-meta Rung-1 guard (`< 5s`, 127.0.0.1 Synth-LLM loopback + real child processes):
 *   1. ONE shared divergence check (`replayDivergenceDetail`): warm-farm replay fails closed `replay_llm_diverged`
 *      and the arena cell `cassette_replay_diverged` on any non-zero unmatched / outOfOrder / droppedCalls / remaining;
 *   2. a tool-less request with no recorded `<key>#text` turn counts as `unmatched` (never a silent `{}`);
 *   3. strict cassette parsing: no `'*'` assetKey default, no `{}` tool-arg coercion, unknown `callKind` / nameless
 *      tool calls rejected with `CassetteParseError`; a corrupt pinned cassette aborts `promote` (real process);
 *   4. the shared multi-workspace profile-failure file: a corrupt file is quarantined (siblings recoverable, never
 *      wiped to `{}`), write failures warn, and concurrent processes' read-modify-writes are serialized.
 */
import assert from 'node:assert/strict'
import { spawn, spawnSync } from 'node:child_process'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync } from 'node:fs'
import { readFileSync, rmSync, writeFileSync } from 'node:fs'
import { join, resolve } from 'node:path'
import { after, describe, it, mock } from 'node:test'
import {
  ArenaCassetteError,
  CASSETTE_REPLAY_DIVERGED,
  openArenaCellCassette,
} from '../scripts/lib/arena-cassette.mts'
import { resolveKovoTmpDir } from '../scripts/lib/kovo-tmpdir.mjs'
import { replayCassettePolicy } from '../scripts/lib/synth-llm/replay-policies.ts'
import { createSynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import * as llmLane from '../scripts/lib/warm-farm-llm-replay.ts'
// @ts-expect-error -- untyped ESM script
import * as harness from '../scripts/warm-farm-cassette-replay.mjs'
import { CassetteParseError, parseCassetteContent } from '../src/server/engine/cassette.ts'
import {
  persistWorkspaceProfileFailureMeta,
  readWorkspaceProfileFailureMap,
} from '../src/server/runtime/llm/model-settings-profile-failures.ts'

const REPO = resolve(import.meta.dirname, '..')
/** Child env without the inherited `NODE_TEST_CONTEXT` (a nested node would otherwise run as a silent test child). */
const childEnv = (): NodeJS.ProcessEnv => {
  const env = { ...process.env }
  delete env.NODE_TEST_CONTEXT
  return env
}
const root = mkdtempSync(join(resolveKovoTmpDir(), 'sl4-fix-4-'))
after(() => rmSync(root, { recursive: true, force: true }))
let n = 0
const scratch = (): string => {
  const d = join(root, `case-${++n}`)
  mkdirSync(d, { recursive: true })
  return d
}
const put = (path: string, body: string): string => {
  mkdirSync(join(path, '..'), { recursive: true })
  writeFileSync(path, body)
  return path
}

const MANIFEST = { format: 'kovo-v9-cassette-v1', app: 'demo', mode: 'black-box', seed: 7 }
const entry = (seq: number, turnIndex: number, over: Record<string, unknown> = {}) => ({
  seq,
  callKind: 'turn',
  assetKey: 'asset_swarm',
  turnIndex,
  text: '',
  toolCalls: [{ name: 'http_send', arguments: { origin: '<origin:0>', path: `/r/${seq}` } }],
  stopReason: 'toolUse',
  ...over,
})
const jsonl = (...lines: readonly unknown[]): string =>
  `${lines.map(l => JSON.stringify(l)).join('\n')}\n`

const telemetry = (over: Partial<llmLane.ReplayLlmTelemetry> = {}): llmLane.ReplayLlmTelemetry => ({
  served: 1,
  remaining: 0,
  sseStreamsCompleted: 1,
  secretLeaksDetected: 0,
  unmatched: 0,
  outOfOrder: 0,
  droppedCalls: 0,
  ...over,
})

async function postTurn(endpoint: string, key: string, tools: boolean): Promise<string> {
  const res = await fetch(`${endpoint}/responses`, {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({
      model: llmLane.REPLAY_MODEL,
      stream: true,
      prompt_cache_key: key,
      input: [{ role: 'user', content: 'start' }],
      tools: tools ? [{ type: 'function', name: 'http_send', parameters: { type: 'object' } }] : [],
    }),
  })
  assert.equal(res.status, 200)
  return res.text()
}

describe('1. one shared cassette divergence check (warm-farm + arena)', () => {
  it('replayDivergenceDetail flags every divergence counter, including unserved remaining turns', () => {
    assert.equal(llmLane.replayDivergenceDetail(telemetry()), null)
    for (const [k, v] of [
      ['unmatched', 1],
      ['outOfOrder', 2],
      ['droppedCalls', 3],
      ['remaining', 4],
    ] as const)
      assert.equal(llmLane.replayDivergenceDetail(telemetry({ [k]: v })), `${k}=${v}`)
  })

  it('the arena cell fails closed on a cassette with unserved remaining turns', async () => {
    const dir = scratch()
    writeFileSync(join(dir, 'minimal__app.jsonl'), '')
    const cell = await openArenaCellCassette({
      mode: 'playback',
      dir,
      engineId: 'minimal',
      target: 'app',
      origins: ['http://127.0.0.1:1'],
      env: {},
      startReplay: async () => ({
        endpoint: 'http://127.0.0.1:1',
        dataDir: dir,
        telemetry: () => telemetry({ remaining: 1 }),
        close: async () => {},
      }),
    })
    await cell.close()
    assert.throws(
      () => cell.finalSummary(),
      (err: unknown) =>
        err instanceof ArenaCassetteError &&
        err.code === CASSETTE_REPLAY_DIVERGED &&
        /remaining=1/.test(err.message),
    )
  })

  it('warm-farm replay fails closed (replay_llm_diverged) when the scan leaves recorded turns unserved', async () => {
    const dir = scratch()
    const runs = join(dir, 'runs')
    const pack = join(dir, 'pack')
    put(join(runs, 'appa', 'cassettes', 'turns.jsonl'), jsonl(MANIFEST, entry(1, 1), entry(2, 2)))
    const quiet = { write: () => {}, stderr: () => {} }
    const promoted = await harness.main(['promote', '--runs-dir', runs, '--pack-dir', pack], {
      ...quiet,
      readSha: () => 'a'.repeat(40),
      deathMap: async () => ({ confirmed: 1, rejectedTop: 0, rejections: [], sqliteCount: 1 }),
    })
    assert.equal(promoted, 0)
    const foundry = join(dir, 'foundry')
    put(join(foundry, 'scripts', 'warm-oss-farm.sh'), '#!/usr/bin/env bash\nexit 0\n')
    const endpoints: string[] = []
    const exec = async (_cmd: string, args: string[]) => {
      if (args.includes('--dry-run'))
        return { code: 0, timedOut: false, stdout: '{"origin":"http://127.0.0.1:3011"}' }
      // Stand-in scan: drives ONE of the two recorded turns over the real SSE wire, then exits 0.
      assert.match(await postTurn(endpoints[0]!, 'v9:asset_swarm', true), /http_send/)
      const scanOut = args[args.indexOf('--out-dir') + 1]!
      put(join(scanOut, 'data', 'kovo.sqlite'), 'db')
      return { code: 0, timedOut: false, stdout: `WARM_FARM_SCAN {"out_dir":"${scanOut}"}\n` }
    }
    const deathMap = async () => ({ confirmed: 1, rejectedTop: 0, rejections: [], sqliteCount: 1 })
    const startReplayLlm = async (input: llmLane.StartReplayLlmInput) => {
      const llm = await llmLane.startReplayLlm(input)
      endpoints.push(llm.endpoint)
      return llm
    }
    const out = join(dir, 'delta.json')
    const argv = ['replay', '--pack-dir', pack, '--farm-dir', join(dir, 'farm')]
    const opts = ['--foundry-dir', foundry, '--out-dir', join(dir, 'out'), '--out', out]
    const code = await harness.main([...argv, ...opts, '--targets', 'appa'], {
      ...quiet,
      exec,
      startReplayLlm,
      deathMap,
    })
    assert.equal(code, 1)
    const report = JSON.parse(readFileSync(out, 'utf8'))
    assert.equal(
      report.targets.find((r: { target: string }) => r.target === 'appa')?.failure,
      'replay_llm_diverged',
    )
    assert.deepEqual(report.llmWire.appa, telemetry({ remaining: 1 }))
  })
})

describe('2. tool-less replay without a recorded #text turn is unmatched', () => {
  it('counts unmatched for an unrecorded tool-less turn and 0 for a recorded one', async () => {
    const dir = scratch()
    const textTurn = entry(1, 1, {
      assetKey: 'asset_t#text',
      text: 'recorded reply',
      toolCalls: [],
    })
    const path = put(join(dir, 'c.jsonl'), jsonl(MANIFEST, textTurn))
    const synth = await createSynthLlmServer()
    try {
      const policy = replayCassettePolicy(path, [])
      synth.registerSession('replay', { policy, seed: 1 })
      const base = synth.baseUrlFor('replay')
      assert.match(await postTurn(base, 'kovo:run1:v9:asset_t:b1', false), /recorded reply/)
      assert.deepEqual(policy.divergence(), { unmatched: 0, outOfOrder: 0, droppedCalls: 0 })
      await postTurn(base, 'kovo:run1:v9:asset_other:b1', false)
      assert.deepEqual(policy.divergence(), { unmatched: 1, outOfOrder: 0, droppedCalls: 0 })
    } finally {
      await synth.close()
    }
  })
})

describe('3. strict cassette parsing', () => {
  const parseError =
    (code: string, manifestSeen = true) =>
    (err: unknown) =>
      err instanceof CassetteParseError &&
      err instanceof SyntaxError &&
      err.code === code &&
      err.manifestSeen === manifestSeen

  it('rejects corrupt entries instead of defaulting them', () => {
    const cases: readonly (readonly [string, Record<string, unknown>])[] = [
      ['missing_asset_key', entry(1, 1, { assetKey: undefined })],
      ['missing_asset_key', entry(1, 1, { assetKey: '  ' })],
      ['unknown_call_kind', entry(1, 1, { callKind: 'mystery' })],
      ['unknown_call_kind', entry(1, 1, { callKind: undefined })],
      ['nameless_tool_call', entry(1, 1, { toolCalls: [{ arguments: {} }] })],
      ['nameless_tool_call', entry(1, 1, { toolCalls: ['http_send'] })],
      [
        'tool_arguments_not_object',
        entry(1, 1, { toolCalls: [{ name: 'x', arguments: '{"a":1}' }] }),
      ],
      ['tool_arguments_not_object', entry(1, 1, { toolCalls: [{ name: 'x', arguments: [1] }] })],
      ['tool_arguments_not_object', entry(1, 1, { toolCalls: [{ name: 'x' }] })],
      ['tool_calls_not_array', entry(1, 1, { toolCalls: undefined })],
      ['invalid_turn_index', entry(1, 0)],
    ]
    for (const [code, bad] of cases)
      assert.throws(() => parseCassetteContent(jsonl(MANIFEST, bad)), parseError(code), code)
    assert.throws(
      () => parseCassetteContent(`${JSON.stringify(MANIFEST)}\n{not json\n`),
      parseError('malformed_json_line'),
    )
    assert.throws(
      () =>
        parseCassetteContent(
          JSON.stringify({ manifest: MANIFEST, turns: [entry(1, 1, { assetKey: '' })] }),
        ),
      parseError('missing_asset_key'),
    )
    assert.throws(
      () => parseCassetteContent('{"kind":"run_started"}\n'),
      parseError('unknown_call_kind', false),
      'an unrelated JSONL file is a cassette SyntaxError without a manifest',
    )
  })

  it('valid recordings (incl. optional text / stopReason / usage) still parse unchanged', () => {
    const parsed = parseCassetteContent(
      jsonl(
        MANIFEST,
        entry(1, 1),
        { seq: 2, callKind: 'turn', assetKey: 'k#text', turnIndex: 2, toolCalls: [] },
        entry(3, 3, {
          callKind: 'wb_plan',
          usage: { inputTokens: 5, outputTokens: 1, cachedInputTokens: 0 },
        }),
      ),
    )
    assert.equal(parsed.manifest?.app, 'demo')
    assert.deepEqual(
      parsed.entries.map(e => [e.callKind, e.assetKey, e.turnIndex, e.text, e.stopReason]),
      [
        ['turn', 'asset_swarm', 1, '', 'toolUse'],
        ['turn', 'k#text', 2, '', 'stop'],
        ['wb_plan', 'asset_swarm', 3, '', 'toolUse'],
      ],
    )
    assert.deepEqual(parsed.entries[0]!.toolCalls[0]!.arguments, {
      origin: '<origin:0>',
      path: '/r/1',
    })
  })

  it('replay refuses a corrupt cassette and warm-farm promote aborts on a corrupt pinned cassette (real process)', () => {
    const dir = scratch()
    const corrupt = jsonl(MANIFEST, entry(1, 1), entry(2, 2, { callKind: 'mystery' }))
    assert.throws(
      () => replayCassettePolicy(put(join(dir, 'bad.jsonl'), corrupt), []),
      CassetteParseError,
    )
    const runs = join(dir, 'runs')
    put(join(runs, 'appa', 'cassettes', 'turns.jsonl'), corrupt)
    put(join(runs, 'appb', 'events.jsonl'), '{"kind":"run_started"}\n')
    assert.equal(harness.discoverCassettes(join(runs, 'appb')).skipped.nonCassetteJsonl, 1)
    const pack = join(dir, 'pack')
    const r = spawnSync(
      process.execPath,
      [
        join(REPO, 'scripts', 'warm-farm-cassette-replay.mjs'),
        'promote',
        '--runs-dir',
        runs,
        '--pack-dir',
        pack,
      ],
      {
        cwd: REPO,
        encoding: 'utf8',
        timeout: 20_000,
        env: childEnv(),
      },
    )
    assert.notEqual(r.status, 0)
    assert.match(r.stderr, /corrupt cassette \(unknown_call_kind\) at entry 3/)
    assert.equal(
      existsSync(join(pack, 'manifest.json')),
      false,
      'no pack is promoted from a corrupt cassette',
    )
  })
})

describe('4. shared multi-workspace profile-failure metadata', () => {
  const FILE = '.model-profile-failures.json'
  const rec = (status: number) => ({
    kind: 'rate_limited' as const,
    hard: false,
    status,
    recordedAt: 1,
  })
  const storage = (directory: string, id: string) => ({ directory, workspace: { id } })
  const warnings = () => {
    const warn = mock.method(console, 'warn', () => {})
    return {
      events: () =>
        warn.mock.calls.map(c => JSON.parse(String(c.arguments[0]).replace(/^\S+ /, '')).event),
      restore: () => warn.mock.restore(),
    }
  }

  it('quarantines a corrupt shared file instead of wiping sibling workspaces to {}', () => {
    for (const body of ['{"w1":{"p1":{"kind":"quota"', '[1,2]']) {
      const dir = scratch()
      writeFileSync(join(dir, FILE), body)
      const w = warnings()
      try {
        persistWorkspaceProfileFailureMeta(storage(dir, 'w2'), 'p2', rec(429))
        assert.deepEqual(w.events(), ['corrupt_quarantined'])
      } finally {
        w.restore()
      }
      const quarantined = readdirSync(dir).filter(f => f.startsWith(`${FILE}.corrupt-`))
      assert.equal(quarantined.length, 1)
      assert.equal(
        readFileSync(join(dir, quarantined[0]!), 'utf8'),
        body,
        'sibling records stay recoverable',
      )
      assert.deepEqual(Object.keys(JSON.parse(readFileSync(join(dir, FILE), 'utf8'))), ['w2'])
      assert.equal(existsSync(join(dir, `${FILE}.lock`)), false, 'lock released')
    }
  })

  it('a read of a corrupt file quarantines it (never rewrites it) and keeps valid siblings on writes', () => {
    const dir = scratch()
    writeFileSync(join(dir, FILE), '{oops')
    const w = warnings()
    try {
      assert.deepEqual(readWorkspaceProfileFailureMap(storage(dir, 'w9')), {})
      assert.deepEqual(w.events(), ['corrupt_quarantined'])
    } finally {
      w.restore()
    }
    assert.equal(existsSync(join(dir, FILE)), false)
    persistWorkspaceProfileFailureMeta(storage(dir, 'w1'), 'p1', rec(500))
    persistWorkspaceProfileFailureMeta(storage(dir, 'w2'), 'p2', rec(503))
    const doc = JSON.parse(readFileSync(join(dir, FILE), 'utf8'))
    assert.deepEqual(Object.keys(doc).sort(), ['w1', 'w2'])
  })

  it('surfaces write failures as warnings and keeps the record in memory', () => {
    const unreadable = scratch()
    mkdirSync(join(unreadable, FILE)) // EISDIR: unreadable, so the write is refused (never clobbered)
    const w = warnings()
    try {
      persistWorkspaceProfileFailureMeta(storage(unreadable, 'w1'), 'p1', rec(401))
      assert.deepEqual(w.events(), ['write_refused'])
      assert.equal(readWorkspaceProfileFailureMap(storage(unreadable, 'w1')).p1?.status, 401)
      if (process.getuid?.() !== 0) {
        const locked = scratch()
        chmodSync(locked, 0o500)
        try {
          persistWorkspaceProfileFailureMeta(storage(locked, 'w1'), 'p1', rec(402))
        } finally {
          chmodSync(locked, 0o700)
        }
        assert.equal(w.events().at(-1), 'lock_failed')
        assert.equal(readWorkspaceProfileFailureMap(storage(locked, 'w1')).p1?.status, 402)
      }
    } finally {
      w.restore()
    }
  })

  it('steals a lock left by a dead holder', () => {
    const dir = scratch()
    const dead = spawnSync(process.execPath, ['-e', '']).pid
    writeFileSync(join(dir, `${FILE}.lock`), String(dead))
    persistWorkspaceProfileFailureMeta(storage(dir, 'w1'), 'p1', rec(500))
    assert.equal(JSON.parse(readFileSync(join(dir, FILE), 'utf8')).w1.p1.status, 500)
    assert.equal(existsSync(join(dir, `${FILE}.lock`)), false)
  })

  it('serializes concurrent read-modify-writes across processes (no lost updates)', async () => {
    const dir = scratch()
    const mod = join(REPO, 'src', 'server', 'runtime', 'llm', 'model-settings-profile-failures.ts')
    const child = (w: number) =>
      new Promise<number>((res, rej) => {
        const src =
          `const m = await import(${JSON.stringify(mod)});` +
          `for (let i = 0; i < 8; i++) m.persistWorkspaceProfileFailureMeta(` +
          `{ directory: ${JSON.stringify(dir)}, workspace: { id: 'shared' } }, 'p${w}_' + i,` +
          `{ kind: 'server', hard: false, status: 500, recordedAt: i })`
        const p = spawn(process.execPath, ['--input-type=module', '-e', src], {
          stdio: 'inherit',
          env: childEnv(),
        })
        p.on('error', rej)
        p.on('close', code => res(code ?? 1))
      })
    assert.deepEqual(await Promise.all([0, 1, 2, 3].map(child)), [0, 0, 0, 0])
    const shared = JSON.parse(readFileSync(join(dir, FILE), 'utf8')).shared
    assert.equal(Object.keys(shared).length, 32, 'every process kept every other process’s records')
  })
})
