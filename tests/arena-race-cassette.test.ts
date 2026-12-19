/**
 * Real-process arena LLM cassette loop (`scripts/lib/arena-cassette.mts`): spawns the ACTUAL `scripts/arena-race.ts`
 * twice against a loopback multi-tenant target:
 *
 *   a) `--record-cassettes <dir>` with a `$0` model profile pointed at a real Synth-LLM loopback listener
 *      (`KOVO_ALLOW_LOCAL_MODEL=1`) -> `<dir>/<engine>__<target>.jsonl` is a non-empty `kovo-v9-cassette-v1` file with
 *      zero secrets / auth headers, and the cell records `cassetteMode: 'record'`;
 *   b) the recording model listener is closed, then `--playback-cassettes <dir>` replays the cell at `$0` over the
 *      Synth-LLM SSE replay lane (`startReplayLlm`): the recording listener sees no new request, the cell's provider
 *      port serves every recorded turn over the wire at `spendUsd = 0`, same engine turn / tool-call counts,
 *      `cassetteMode: 'playback'`;
 *      `cassetteMode: 'playback'`, and the replay wire's `cassetteTelemetry` (served / remaining / 0 secret leaks);
 *   c) playback with a missing cassette fails the cell fast with a clear error (never a live endpoint);
 *   d) a replay wire that saw a registered secret fails closed with `cassette_secret_leak_detected`.
 */
import assert from 'node:assert/strict'
import { type ChildProcess, spawn } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { after, before, describe, it } from 'node:test'
import { hasSecretLeak, loadCassetteFile } from '../src/server/engine/cassette.ts'
import { seedReplayDataDir } from '../scripts/lib/warm-farm-llm-replay.ts'
import { scriptedPolicy } from '../scripts/lib/synth-llm/replay-policies.ts'
import { createSynthLlmServer, type SynthLlmServer } from '../scripts/lib/synth-llm/server.ts'
import { CASSETTE_SECRET_LEAK, openArenaCellCassette } from '../scripts/lib/arena-cassette.mts'

const ROOT = resolve(import.meta.dirname, '..')
const ARENA = join(ROOT, 'scripts', 'arena-race.ts')
const ENGINE = 'coding-swarm-coordinator'
const APP = 'cassette-app'
const CELL_ID = `${ENGINE}@${APP}`
const SESSION = 'arena-cassette'
const MODEL_KEY = `sk-v9-${'a1b2c3d4'.repeat(4)}`
const PERSONA_TOKENS = ['tok-cassette-alice', 'tok-cassette-bob']

/**
 * Hard wall-clock bound per arena-race child: a hung cell is SIGKILLed (its `close` still settles the run with a
 * null code) instead of pinning the test process; every child still alive at teardown is SIGKILLed in `after()`.
 */
const ARENA_CHILD_TIMEOUT_MS = 180_000
const children = new Set<ChildProcess>()
const roots: string[] = []
let target: Server | null = null
let synth: SynthLlmServer | null = null
after(async () => {
  for (const child of children) child.kill('SIGKILL')
  target?.closeAllConnections()
  target?.close()
  await synth?.close()
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  roots.push(d)
  return d
}

const sendJson = (res: ServerResponse, status: number, body: unknown): void => {
  res.writeHead(status, { 'content-type': 'application/json' })
  res.end(JSON.stringify(body))
}
function targetHandler(req: IncomingMessage, res: ServerResponse): void {
  const url = new URL(req.url ?? '/', 'http://target')
  if (url.pathname === '/') {
    res.writeHead(200, { 'content-type': 'text/html' })
    return void res.end('<html><title>items</title></html>')
  }
  const who = { 'tok-cassette-alice': 'alice', 'tok-cassette-bob': 'bob' }[
    (req.headers.authorization ?? '').replace(/^Bearer /, '')
  ]
  if (!who) return sendJson(res, 401, { error: 'unauthenticated' })
  if (url.pathname === '/api/items') return sendJson(res, 200, [{ id: '1', owner: who }])
  return sendJson(res, 404, { error: 'not found' })
}

interface Fx {
  readonly targetUrl: string
  readonly dataDir: string
  readonly personasJson: string
  readonly cassetteDir: string
}
let fx: Fx

before(async () => {
  target = createServer(targetHandler)
  await new Promise<void>(done => target!.listen(0, '127.0.0.1', done))
  const targetUrl = `http://127.0.0.1:${(target.address() as AddressInfo).port}`
  synth = await createSynthLlmServer()
  // Two real tool turns (the first names the live target origin, recorded as `<origin:0>`), then the Universal Root
  // Agent ends via finish_scan: the first call on `proves_run === 0` gets one raw-fact reflection, the second is
  // always honored (a tool-less reply never ends the Root). Both tool turns are host-served `kovo-board` builtins:
  // this hermetic suite has no worker image, and a sandbox that cannot start settles the cell `sandbox_unavailable`.
  const call = (name: string, args: Record<string, unknown>) => ({
    kind: 'tool_calls' as const,
    calls: [{ name, arguments: args }],
    label: 'arena-cassette',
  })
  const bash = (command: string) => call('bash', { command })
  const finish = () => call('finish_scan', { disposition: 'inconclusive', summary: 'cassette' })
  const turns = [
    bash(`kovo-board fact target origin ${targetUrl}/api/items`),
    bash('kovo-board note cassette tool turn two'),
    finish(),
    finish(),
  ]
  synth.registerSession(SESSION, { policy: scriptedPolicy(turns), seed: 1, secrets: [MODEL_KEY] })
  const dataDir = join(tempDir('kovo-arena-cassette-data-'), 'data')
  await seedReplayDataDir(dataDir, synth.baseUrlFor(SESSION), MODEL_KEY)
  const cfg = tempDir('kovo-arena-cassette-cfg-')
  const personasJson = join(cfg, 'personas.json')
  const persona = (tenant: string) => ({
    headers: { authorization: `Bearer tok-cassette-${tenant}` },
    tenant,
    role: 'member',
  })
  writeFileSync(personasJson, JSON.stringify({ alice: persona('alice'), bob: persona('bob') }))
  fx = {
    targetUrl,
    dataDir,
    personasJson,
    cassetteDir: tempDir('kovo-arena-cassettes-'),
  }
  // The missing-cassette playback cell shares no state with the record -> playback pair: its real process runs in the
  // background from here, overlapping the record spawn, and its test awaits the result.
  const missingOut = join(tempDir('kovo-arena-cassette-out-'), 'cell.json')
  const missingRun = arena(['--playback-cassettes', tempDir('kovo-arena-no-cassette-')], missingOut)
  missingCassette = missingRun.then(run => ({ out: missingOut, run }))
})
let missingCassette: Promise<{ readonly out: string; readonly run: Run }> | null = null

interface Run {
  readonly code: number | null
  readonly stderr: string
  readonly ms: number
}
function arena(extra: readonly string[], out: string): Promise<Run> {
  const argv = [
    ARENA,
    '--engines',
    ENGINE,
    '--apps',
    APP,
    '--target-urls',
    `${APP}=${fx.targetUrl}`,
    '--personas-json',
    fx.personasJson,
    '--budget',
    '1',
    '--local',
    '--skip-smoke',
    '--out',
    out,
    '--run-dir',
    tempDir('kovo-arena-cassette-run-'),
    ...extra,
  ]
  const env: NodeJS.ProcessEnv = {
    ...process.env,
    KOVO_ALLOW_LOCAL_MODEL: '1',
    KOVO_TMPDIR: tempDir('kovo-arena-cassette-tmp-'),
    // The Root alone (`max_children === 0`, ends via its scripted finish_scan): a deterministic turn count for
    // record vs playback.
    KOVO_WORKER_CONCURRENCY: '1',
  }
  delete env.NODE_TEST_CONTEXT
  delete env.KOVO_DATA_DIR
  delete env.KOVO_LLM_CASSETTE_RECORD
  delete env.KOVO_LLM_CASSETTE_PLAYBACK
  const started = Date.now()
  const child = spawn(process.execPath, argv, {
    cwd: ROOT,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout: ARENA_CHILD_TIMEOUT_MS,
    killSignal: 'SIGKILL',
  })
  children.add(child)
  let stderr = ''
  child.stderr.on('data', (c: Buffer) => (stderr += c.toString('utf8')))
  child.stdout.resume()
  return new Promise(done =>
    child.on('close', (code, signal) => {
      children.delete(child)
      if (signal)
        stderr += `\n[arena-race child killed by ${signal} after ${ARENA_CHILD_TIMEOUT_MS}ms bound]`
      done({ code, stderr, ms: Date.now() - started })
    }),
  )
}

type Cell = Record<string, unknown> & { readonly turnsUsed: number; readonly cassetteMode?: string }
function readDoc(out: string, run: Run): { results: Cell[]; errors: Array<{ error: string }> } {
  assert.ok(existsSync(out), `no cell JSON (exit=${run.code})\n${run.stderr}`)
  return JSON.parse(readFileSync(out, 'utf8')) as {
    results: Cell[]
    errors: Array<{ error: string }>
  }
}
function runtimeCounters(stderr: string): Record<string, number> {
  const line = stderr.split('\n').find(l => l.startsWith(`${CELL_ID}: llm=`))
  assert.ok(line, `the cell printed its runtime counters\n${stderr}`)
  return JSON.parse(line.slice(line.lastIndexOf(' runtime=') + ' runtime='.length)) as Record<
    string,
    number
  >
}

describe('arena-race LLM cassette record -> $0 playback (real process)', () => {
  let recordedTurns = 0
  let recordedToolCalls = 0
  let recordedCalls = 0
  // Per-call worker tool dispatch counters of the two scripted calls (`kovo-board fact ...`, then `ls`). `ls` runs
  // in the run sandbox when the host opened one (`tool.sandbox_exec`), else host-side read-only (`tool.read_only`).
  const TOOL_COUNTERS = [
    'coding_swarm_minimal.tool.kovo_board',
    'coding_swarm_minimal.tool.sandbox_exec',
    'coding_swarm_minimal.tool.read_only',
  ]
  const toolCalls = (c: Record<string, number>): number =>
    TOOL_COUNTERS.reduce((n, k) => n + (c[k] ?? 0), 0)
  const cassette = (): string => join(fx.cassetteDir, `${ENGINE}__${APP}.jsonl`)

  it('records every live LLM turn into <dir>/<engine>__<target>.jsonl with zero secrets', async () => {
    const out = join(tempDir('kovo-arena-cassette-out-'), 'cell.json')
    const run = await arena(['--data-dir', fx.dataDir, '--record-cassettes', fx.cassetteDir], out)
    const doc = readDoc(out, run)
    assert.deepEqual(doc.errors, [], run.stderr)
    const cell = doc.results[0]!
    assert.equal(cell.cassetteMode, 'record')
    assert.equal(cell.cassettePath, cassette())
    const counters = runtimeCounters(run.stderr)
    const liveCalls = counters['llm.calls'] ?? 0
    assert.ok(liveCalls >= 1, 'the cell dialed the loopback model')
    assert.equal(synth!.getTelemetry(SESSION).requests, liveCalls)
    // Raw per-call latency + provider back-pressure counters persisted into the cell JSON (pure numbers).
    const latency = cell.llmLatency as Record<string, unknown>
    assert.equal(latency.llmCalls, liveCalls)
    assert.equal(latency.rateLimit429Count, 0)
    assert.equal(latency.governorWaitMs, 0)
    for (const k of ['p50Ms', 'p95Ms', 'maxMs', 'stallsOver10s'])
      assert.equal(typeof latency[k], 'number', k)
    assert.ok((latency.p50Ms as number) <= (latency.p95Ms as number))
    assert.ok((latency.p95Ms as number) <= (latency.maxMs as number))

    const raw = readFileSync(cassette(), 'utf8')
    const { manifest, entries } = loadCassetteFile(cassette())
    assert.equal(manifest?.format, 'kovo-v9-cassette-v1')
    assert.equal(entries.length, liveCalls, 'one cassette turn per served LLM call')
    const toolTurns = entries.filter(e => e.toolCalls.length > 0)
    assert.ok(toolTurns.length >= 2, 'the scripted tool turns were recorded')
    assert.match(JSON.stringify(toolTurns[0]!.toolCalls), /<origin:0>\/api\/items/)
    assert.equal(hasSecretLeak(raw), false)
    for (const secret of [MODEL_KEY, ...PERSONA_TOKENS, fx.targetUrl])
      assert.ok(!raw.includes(secret), 'no key, persona token, or raw loopback origin is recorded')
    assert.doesNotMatch(raw, /authorization|bearer/i)
    recordedTurns = cell.turnsUsed
    recordedCalls = liveCalls
    recordedToolCalls = toolCalls(counters)
    assert.ok(
      recordedToolCalls >= 2,
      `the worker executed the scripted tool calls: ${JSON.stringify(counters)}`,
    )
  })

  it('replays the cell at $0 over the SSE replay lane with the recording listener shut down', async () => {
    assert.ok(existsSync(cassette()), 'the record pass wrote the cassette')
    const servedBefore = synth!.getTelemetry(SESSION).requests
    await synth!.close()
    const out = join(tempDir('kovo-arena-cassette-out-'), 'cell.json')
    const run = await arena(['--playback-cassettes', fx.cassetteDir], out)
    const doc = readDoc(out, run)
    assert.deepEqual(doc.errors, [], run.stderr)
    const cell = doc.results[0]!
    assert.equal(cell.cassetteMode, 'playback')
    assert.equal(cell.cassettePath, cassette())
    assert.equal(cell.turnsUsed, recordedTurns, 'playback reproduces the recorded turn count')
    const wire = cell.cassetteTelemetry as Record<string, number> | undefined
    assert.ok(wire, 'playback cells surface the replay wire telemetry')
    assert.equal(wire.served, recordedCalls, 'every recorded turn was served by the replay policy')
    assert.equal(wire.remaining, 0, 'the cassette was fully consumed')
    assert.equal(wire.secretLeaksDetected, 0)
    assert.equal(typeof wire.sseStreamsCompleted, 'number')
    const counters = runtimeCounters(run.stderr)
    assert.equal(
      counters['llm.calls'] ?? 0,
      recordedCalls,
      'every recorded turn is served over the replay wire',
    )
    assert.match(run.stderr, new RegExp(`${CELL_ID}: llm=kovo-warm-farm-cassette-replay `))
    assert.equal(toolCalls(counters), recordedToolCalls, 'the recorded tool calls are replayed')
    assert.equal(synth!.getTelemetry(SESSION).requests, servedBefore)
    assert.equal(cell.spendUsd, 0)
    // "Replays in seconds" is pinned by the cell's own wait counters, never by a wall-clock budget: elapsedSec of a
    // CPU-bound child process scales with host load (the gate runs files concurrently). A slow playback means a
    // retry ladder, a 429 / Retry-After hold, a profile failover, a stalled call, or a diverged replay wire.
    for (const k of ['unmatched', 'outOfOrder', 'droppedCalls']) assert.equal(wire[k], 0, k)
    assert.equal(counters['llm.retries'] ?? 0, 0, 'playback never retried a replayed turn')
    assert.equal(counters['llm.profile_failovers'] ?? 0, 0, 'playback never failed over')
    const latency = cell.llmLatency as Record<string, number>
    assert.equal(latency.llmCalls, recordedCalls)
    assert.equal(latency.rateLimit429Count, 0)
    assert.equal(latency.governorWaitMs, 0, 'the retry governor never held a replayed turn')
    // `stallsOver10s` is a wall-clock bucket (scales with host load); pin it by counter invariants only.
    assert.ok(Number.isInteger(latency.stallsOver10s), 'stallsOver10s is an integer call counter')
    assert.ok(
      latency.stallsOver10s >= 0 && latency.stallsOver10s <= latency.llmCalls,
      `stallsOver10s counts a subset of the replayed calls: ${JSON.stringify(latency)}`,
    )
  })

  it('fails the cell fast when the playback cassette is missing', async () => {
    assert.ok(missingCassette, 'the background missing-cassette cell was started')
    const { out, run } = await missingCassette
    const doc = readDoc(out, run)
    assert.match(doc.errors.map(e => e.error).join('\n'), /cassette not found for playback/)
  })

  it('fails closed with cassette_secret_leak_detected when the replay wire saw a registered secret', async () => {
    const dir = tempDir('kovo-arena-leak-')
    writeFileSync(join(dir, `${ENGINE}__${APP}.jsonl`), '')
    let closed = 0
    const telemetry = {
      served: 2,
      remaining: 0,
      sseStreamsCompleted: 2,
      secretLeaksDetected: 1,
      unmatched: 0,
      outOfOrder: 0,
      droppedCalls: 0,
    }
    const cell = await openArenaCellCassette({
      mode: 'playback',
      dir,
      engineId: ENGINE,
      target: APP,
      origins: ['http://127.0.0.1:1'],
      env: {},
      startReplay: async () => ({
        endpoint: 'http://127.0.0.1:1',
        dataDir: dir,
        telemetry: () => telemetry,
        close: async () => void closed++,
      }),
    })
    await cell.close()
    assert.equal(closed, 1)
    assert.throws(
      () => cell.finalSummary(),
      (err: Error & { code?: string }) =>
        err.code === CASSETTE_SECRET_LEAK && err.message.startsWith(CASSETTE_SECRET_LEAK),
    )
  })
})
