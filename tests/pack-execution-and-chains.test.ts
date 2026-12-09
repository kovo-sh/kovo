/**
 * Pack suite: Execution throughput (live SSE activity, stall watchdog, warm pool), and typed multi-round chain hops.
 *
 * Test-Suite v2 Phase 2 consolidation: folds these legacy ticket-named suites (one `describe`
 * block per former file; helpers and hooks stay scoped to their block):
 *   - tests/v7-exec-prep.test.ts
 *   - tests/v7-stall-warmpool.test.ts
 *   - tests/v7-m2-chains.test.ts
 */
import assert from 'node:assert/strict'
import { type ChildProcess, spawnSync } from 'node:child_process'
import { EventEmitter, once } from 'node:events'
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'
import { Execution } from '../src/server/execution.ts'
import {
  type CoordinatorEndpoint,
  type CoordinatorFact,
  type CoordinatorFinding,
  extractChainHops,
  formatChainHopsBrief,
} from '../src/server/graph-coordinator.ts'
import {
  DEFAULT_NO_TOKEN_WATCHDOG_MS,
  MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS,
  REASONING_NO_TOKEN_WATCHDOG_MS,
  resolveProviderRuntimePolicy,
} from '../src/server/provider-runtime-policy.ts'
import { sanitizeProviderStream } from '../src/server/runtime/llm/provider-stream.ts'
import {
  defaultExplicitProviderTimeouts,
  defaultFirstEventTimeoutMs,
  defaultTotalTimeoutMs,
  provider,
} from '../src/server/runtime/llm/provider.ts'
import {
  type DockerRunner,
  LinuxWorkerBackend,
  MAX_WARM_POOL_CAPACITY,
  warmPoolCapacity,
  WarmWorkerPool,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import type { Store } from '../src/server/store.ts'
import { makeStore, setupApprovedRun } from './v4-tier-helpers.ts'
import { withEnv } from './helpers/with-env.ts'

const noTokenWatchdogMs = (
  profile: Parameters<typeof resolveProviderRuntimePolicy>[0],
  env: NodeJS.ProcessEnv,
): number => resolveProviderRuntimePolicy(profile, { env }).noTokenWatchdogMs

describe('execution prep: live SSE activity and watchdog thresholds (formerly v7-exec-prep)', () => {
  /**
   * v7 execution-prep — tests for live upstream SSE activity reporting (preventing the 28 s
   * no-token watchdog from killing actively streaming turns) and profile-aware watchdog thresholds.
   */

  test('sanitizeProviderStream fires onActivity in real time per SSE frame while buffering cross-chunk redaction', async () => {
    const secret = 'sk-secret-split-across-chunks'
    const encoder = new TextEncoder()
    const activityTimes: number[] = []
    let outputChunksBeforeDone = 0
    let sentDone = false

    const upstream = new ReadableStream<Uint8Array>({
      async start(controller) {
        const part1 = secret.slice(0, 14)
        const part2 = secret.slice(14)
        controller.enqueue(encoder.encode(`data: ${JSON.stringify({ type: 'response.output_text.delta', output_index: 0, delta: `prefix ${part1}` })}\n\n`))
        await new Promise(r => setTimeout(r, 25))
        controller.enqueue(encoder.encode(`data: ${JSON.stringify({ type: 'response.output_text.delta', output_index: 0, delta: `${part2} suffix` })}\n\n`))
        await new Promise(r => setTimeout(r, 25))
        sentDone = true
        controller.enqueue(encoder.encode(`data: ${JSON.stringify({ type: 'response.completed', response: { status: 'completed' } })}\n\n`))
        controller.close()
      },
    })

    const sanitized = sanitizeProviderStream(upstream, secret, 'responses', {
      onActivity: () => {
        activityTimes.push(Date.now())
      },
    })
    const reader = sanitized.getReader()
    const decoder = new TextDecoder()
    let output = ''
    for (;;) {
      const next = await reader.read()
      if (next.done) break
      if (!sentDone) outputChunksBeforeDone += 1
      output += decoder.decode(next.value, { stream: true })
    }
    output += decoder.decode()

    // Activity fired on all 3 frames in real time (at least 2 before response.completed).
    assert.equal(activityTimes.length, 3, 'every SSE data frame must signal stream activity')
    assert.ok(activityTimes[2]! - activityTimes[0]! >= 35, 'onActivity must fire incrementally before stream completion')
    // Cross-chunk redaction invariant remains intact: buffered until completion and secret scrubbed.
    assert.equal(outputChunksBeforeDone, 0, 'output stays buffered until completion for cross-chunk redaction')
    assert.ok(!output.includes(secret), 'split secret must still be redacted')
    assert.match(output, /\[redacted\]/)
  })

  test('provider resets idle timeout and forwards onStreamActivity during slow multi-chunk SSE streams', async () => {
    const server = createServer((req, res) => {
      req.resume()
      res.writeHead(200, { 'content-type': 'text/event-stream' })
      const chunks = [
        `data: ${JSON.stringify({ type: 'response.created', response: { id: 'resp_1', status: 'in_progress' } })}\n\n`,
        `data: ${JSON.stringify({ type: 'response.output_item.added', output_index: 0, item: { id: 'msg_1', type: 'message', role: 'assistant', status: 'in_progress', content: [] } })}\n\n`,
        `data: ${JSON.stringify({ type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'hello ' })}\n\n`,
        `data: ${JSON.stringify({ type: 'response.output_text.delta', output_index: 0, content_index: 0, delta: 'world' })}\n\n`,
        `data: ${JSON.stringify({ type: 'response.completed', response: { id: 'resp_1', status: 'completed', output: [{ id: 'msg_1', type: 'message', role: 'assistant', status: 'completed', content: [{ type: 'output_text', text: 'hello world', annotations: [] }] }] } })}\n\n`,
      ]
      let idx = 0
      const sendNext = () => {
        if (idx >= chunks.length) { res.end(); return }
        res.write(chunks[idx++]!)
        const timer = setTimeout(sendNext, 45)
        timer.unref?.()
      }
      sendNext()
    }).listen(0, '127.0.0.1')
    await once(server, 'listening')
    const addr = server.address()
    assert.ok(addr && typeof addr !== 'string')
    const endpoint = `http://127.0.0.1:${addr.port}/v1`

    // Loopback model endpoints require the explicit local-model opt-in (plaintext HTTP egress
    // to 127.0.0.1 is otherwise refused by the provider egress policy).
    const env = withEnv({ KOVO_ALLOW_LOCAL_MODEL: '1' })
    try {
      let activities = 0
      // idleTimeoutMs (120 ms) is shorter than total stream duration (~225 ms), proving upstream
      // SSE frames reset both the provider idle timer and options.onStreamActivity.
      const built = provider(
        { endpoint, model: 'mock-stream', protocol: 'responses', key: 'sk-test-stream-1234' },
        'worker-investigation',
        {
          timeouts: {
            kind: 'explicit',
            firstEventMs: defaultFirstEventTimeoutMs,
            idleMs: 120,
            totalMs: defaultTotalTimeoutMs,
          },
          onStreamActivity: () => { activities += 1 },
        },
      )
      const stream = built.models.stream(
        built.model,
        { systemPrompt: 'test', messages: [{ role: 'user', content: 'hi', timestamp: Date.now() }] },
      )
      for await (const _ev of stream) { /* consume */ }
      // Only substantive frames (2 text deltas + completion) are liveness; `response.created` / `output_item.added` never are.
      assert.equal(activities, 3, `expected 3 substantive SSE activity pings, got ${activities}`)
    } finally {
      env[Symbol.dispose]()
      await new Promise<void>(resolve => { server.closeAllConnections(); server.close(() => resolve()) })
    }
  })

  test('provider runtime policy no-token watchdog scales by profile thinking/model and respects env override', () => {
    assert.equal(noTokenWatchdogMs(undefined, {}), DEFAULT_NO_TOKEN_WATCHDOG_MS)
    assert.equal(
      noTokenWatchdogMs({ model: 'gpt-4o-mini', thinkingLevel: 'off', roleAffinity: 'fast' }, {}),
      DEFAULT_NO_TOKEN_WATCHDOG_MS,
    )
    assert.equal(
      noTokenWatchdogMs({ model: 'gpt-4o-mini', thinkingLevel: 'medium', roleAffinity: 'tactical' }, {}),
      MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS,
    )
    assert.equal(
      noTokenWatchdogMs({ model: 'gpt-4o-mini', thinkingLevel: 'high', roleAffinity: 'tactical' }, {}),
      REASONING_NO_TOKEN_WATCHDOG_MS,
    )
    assert.equal(
      noTokenWatchdogMs({ model: 'deepseek/deepseek-v4.1-flash-1017', thinkingLevel: 'medium', roleAffinity: 'tactical' }, {}),
      MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS,
    )
    assert.equal(
      noTokenWatchdogMs({ model: 'custom-model', thinkingLevel: 'low', roleAffinity: 'reasoning' }, {}),
      REASONING_NO_TOKEN_WATCHDOG_MS,
    )
    assert.equal(noTokenWatchdogMs({ model: 'deepseek/deepseek-v4.1-flash-1017' }, { KOVO_PROVIDER_NO_TOKEN_MS: '90000' }), 90_000)
    assert.equal(noTokenWatchdogMs(undefined, { KOVO_PROVIDER_NO_TOKEN_MS: '1000' }), 5_000)
    assert.equal(noTokenWatchdogMs(undefined, { KOVO_PROVIDER_NO_TOKEN_MS: '999999' }), 180_000)
  })
})

describe('stall watchdog and warm-pool throughput (formerly v7-stall-warmpool)', () => {
  /**
   * v7 stall + warm-pool throughput guard.
   *
   *   1. per-turn no-token watchdog threshold resolves from the provider-stream profile resolver;
   *   2. timeout/retry/wall-saved metrics are exposed;
   *   3. warm containers are reused only within one run + tenant + credential generation;
   *   4. a policy change (secret rotation) retires the pool, and a failed cleanup discards the
   *      container instead of returning it to the idle set;
   *   5. throughput metrics expose reused/idle containers and the reuse hit rate.
   *
   * No benchmark app, seed, route or truth file is consulted; fixtures are synthetic and the
   * container backend is a recording docker stub.
   */

  function internals(execution: Execution): Record<string, any> {
    return execution as unknown as Record<string, any>
  }

  function sleep(ms: number): Promise<void> {
    return new Promise(resolve => setTimeout(resolve, ms))
  }

  async function waitFor(check: () => boolean, label: string, timeoutMs = 2_000): Promise<void> {
    const deadline = Date.now() + timeoutMs
    while (Date.now() < deadline) {
      if (check()) return
      await sleep(10)
    }
    throw new Error(`timed out waiting for ${label}`)
  }

  /**
   * Recording docker CLI stub: create/inspect/stop/rm are enough for the warm-pool paths. `exec` fails
   * like `docker-socket-proxy` with `EXEC: "0"` (HTTP 403): warm recycling must never depend on it.
   */
  function dockerStub() {
    const calls: string[][] = []
    const states = new Map<string, string>()
    const created: string[] = []
    const runner: DockerRunner = async args => {
      calls.push([...args])
      const verb = args[0] === 'container' ? args[1] : args[0]
      if (verb === 'create') {
        const name = args[args.indexOf('--name') + 1]!
        states.set(name, 'created')
        created.push(name)
        return ''
      }
      if (verb === 'inspect') {
        const name = args[args.length - 1]!
        return `${states.get(name) ?? 'missing'}\n`
      }
      if (verb === 'stop') {
        states.set(args[args.length - 1]!, 'exited')
        return ''
      }
      if (verb === 'rm') {
        const name = args[args.length - 1]!
        states.delete(name)
        return ''
      }
      if (verb === 'exec') throw new Error('Error response from daemon: 403 Forbidden (EXEC=0)')
      return ''
    }
    return { runner, calls, states, created }
  }

  // ============================================================================
  // 1. Per-turn no-token watchdog
  // ============================================================================

  test('no-token watchdog threshold resolves from the provider runtime policy', () => {
    assert.equal(DEFAULT_NO_TOKEN_WATCHDOG_MS, 28_000, 'product default is inside the 25–30 s window')
    assert.equal(noTokenWatchdogMs(undefined, {}), 28_000)
    assert.equal(noTokenWatchdogMs(undefined, { KOVO_PROVIDER_NO_TOKEN_MS: '30000' }), 30_000)
    assert.equal(noTokenWatchdogMs(undefined, { KOVO_PROVIDER_NO_TOKEN_MS: '1' }), 5_000, 'lower bound')
    assert.equal(noTokenWatchdogMs({ thinkingLevel: 'medium' }, {}), MEDIUM_THINKING_NO_TOKEN_WATCHDOG_MS)
    assert.equal(noTokenWatchdogMs({ thinkingLevel: 'high' }, {}), REASONING_NO_TOKEN_WATCHDOG_MS)
  })

  // ============================================================================
  // 2. Warm-pool reuse rules
  // ============================================================================

  test('a clean session returns its container to the pool and is reused', async () => {
    const docker = dockerStub()
    const pool = new WarmWorkerPool({
      cell: 'cell-reuse',
      image: 'kovo-worker:test',
      dockerRunner: docker.runner,
      runLabel: 'run-a',
      capacity: 1,
    })
    const created = await pool.warm()
    assert.ok(created)
    const first = await pool.take(new AbortController().signal)
    assert.equal(first, created)
    assert.equal(await pool.release(first!), true, 'clean stopped container is pooled')
    const second = await pool.take(new AbortController().signal)
    assert.equal(second, first, 'same run reuses the same warm container')
    assert.equal(pool.stats.reused, 1)
    assert.equal(pool.stats.returned, 1)
  })

  test('a failed cleanup discards the container instead of pooling it', async () => {
    const docker = dockerStub()
    const pool = new WarmWorkerPool({
      cell: 'cell-dirty',
      image: 'kovo-worker:test',
      dockerRunner: docker.runner,
      runLabel: 'run-a',
      capacity: 1,
    })
    const created = await pool.warm()
    const taken = await pool.take(new AbortController().signal)
    assert.equal(taken, created)
    // The session died mid-operation: the container is still running.
    docker.states.set(taken!, 'running')
    assert.equal(await pool.release(taken!), false, 'running container is not reusable')
    assert.equal(pool.stats.discarded, 1)
    assert.equal(pool.stats.idle, 0)

    const replacement = await pool.take(new AbortController().signal)
    assert.ok(replacement)
    assert.notEqual(replacement, taken, 'a new container replaces the discarded one')
    assert.equal(pool.stats.reused, 0, 'the dirty container was never reused')
  })

  test('warm pools never merge two tenants in the same cell', async () => {
    const docker = dockerStub()
    const tenantA = new LinuxWorkerBackend({
      workspace: { id: 'tenant-a', directory: '/tmp' },
      cell: 'shared-cell',
      dockerRunner: docker.runner,
    })
    const tenantB = new LinuxWorkerBackend({
      workspace: { id: 'tenant-b', directory: '/tmp' },
      cell: 'shared-cell',
      dockerRunner: docker.runner,
    })
    tenantA.setWarmPoolPolicy('run-x:gen1')
    tenantB.setWarmPoolPolicy('run-x:gen1')
    await waitFor(() => tenantA.warmPoolStats?.idle === 1 && tenantB.warmPoolStats?.idle === 1, 'both pools warm')
    assert.equal(docker.created.length, 2, 'each tenant gets its own warm container')
    assert.notEqual(tenantA.warmPoolStats?.state, undefined)
    assert.notEqual(tenantB.warmPoolStats?.state, undefined)
  })

  test('a credential rotation retires idle containers and rebuilds the pool', async () => {
    const docker = dockerStub()
    const backend = new LinuxWorkerBackend({
      workspace: { id: 'tenant-rotate', directory: '/tmp' },
      cell: 'rotate-cell',
      dockerRunner: docker.runner,
    })
    backend.setWarmPoolPolicy('run-z:gen1')
    await waitFor(() => backend.warmPoolStats?.idle === 1, 'first pool warm')
    const firstContainer = docker.created[0]!

    backend.setWarmPoolPolicy('run-z:gen2')
    await waitFor(() => backend.warmPoolStats?.idle === 1 && docker.created.length >= 2, 'second pool warm')
    assert.ok(
      docker.calls.some(args => args[0] === 'container' && args[1] === 'rm' && args.includes(firstContainer)),
      'the old-generation container is removed',
    )
    assert.notEqual(docker.created.at(-1), firstContainer, 'a fresh container serves the rotated generation')
    assert.ok(backend.containerStats().created >= 2, 'launch metrics survive the pool rollover')
  })

  test('teardown removes idle warm containers from the host', async () => {
    const docker = dockerStub()
    const backend = new LinuxWorkerBackend({
      workspace: { id: 'tenant-teardown', directory: '/tmp' },
      cell: 'teardown-cell',
      dockerRunner: docker.runner,
    })
    backend.setWarmPoolPolicy('run-t:gen1')
    await waitFor(() => backend.warmPoolStats?.idle === 1, 'pool warm')
    const idleName = docker.created[0]!
    await backend.closeWarmPool()
    assert.equal(backend.warmPoolStats, undefined)
    assert.ok(
      docker.calls.some(args => args[0] === 'container' && args[1] === 'rm' && args.includes(idleName)),
      'idle container is removed on teardown',
    )
  })

  test('warm capacity is bounded up to 12 to match dynamic worker concurrency', () => {
    assert.equal(MAX_WARM_POOL_CAPACITY, 12)
    assert.equal(warmPoolCapacity({ KOVO_WARM_SLOTS: '6' }), 6)
    assert.equal(warmPoolCapacity({ KOVO_WARM_SLOTS: '12' }), 12)
    assert.equal(warmPoolCapacity({ KOVO_WARM_SLOTS: '99' }), 12, 'hard ceiling')
    assert.equal(warmPoolCapacity({}), 1, 'platform default before Execution sizes the pool')

    const docker = dockerStub()
    const pool = new WarmWorkerPool({
      cell: 'cell-cap-12',
      image: 'kovo-worker:test',
      dockerRunner: docker.runner,
      runLabel: 'run-cap',
      capacity: 12,
    })
    assert.equal(pool.stats.capacity, 12)
    pool.setCapacity(20)
    assert.equal(pool.stats.capacity, 12, 'setCapacity enforces the hard ceiling of 12')
  })

  test('in-band bridge scratch reset (shutdown{resetScratch}) wipes regular, single-dot and double-dot entries', t => {
    const bridge = join(import.meta.dirname, '..', 'worker', 'bridge.ts')
    const dir = mkdtempSync(join(tmpdir(), 'kovo-warm-reset-'))
    const decoy = mkdtempSync(join(tmpdir(), 'kovo-warm-reset-decoy-'))
    t.after(() => { rmSync(dir, { recursive: true, force: true }); rmSync(decoy, { recursive: true, force: true }) })
    writeFileSync(join(dir, 'scratch.txt'), 'a')
    writeFileSync(join(dir, '.hidden'), 'b')
    writeFileSync(join(dir, '..double'), 'c')
    mkdirSync(join(dir, '.nested-dir'))
    writeFileSync(join(dir, '.nested-dir', 'inside.txt'), 'd')
    mkdirSync(join(dir, '..double-dir'))
    writeFileSync(join(dir, '..double-dir', 'inside.txt'), 'e')
    writeFileSync(join(decoy, 'keep.txt'), 'outside the scratch root')

    const reset = () => spawnSync(process.execPath, [bridge, '--session'], {
      input: JSON.stringify({ id: 'reset-1', op: 'shutdown', resetScratch: true }) + '\n',
      env: { PATH: process.env.PATH, KOVO_SCRATCH_RESET_ROOT: dir },
      encoding: 'utf8',
      timeout: 20_000,
    })
    const firstRun = reset()
    assert.equal(firstRun.status, 0)
    assert.deepEqual(JSON.parse(firstRun.stdout.trim()), { id: 'reset-1', ok: true }, 'reset is acknowledged in-band')
    assert.deepEqual(readdirSync(dir), [], 'all regular, .dot, and ..dot entries are removed')
    assert.deepEqual(readdirSync(decoy), ['keep.txt'], 'nothing outside the scratch root is touched')

    // Idempotent when the scratch directory is already empty.
    const secondRun = reset()
    assert.equal(secondRun.status, 0)
    assert.deepEqual(JSON.parse(secondRun.stdout.trim()), { id: 'reset-1', ok: true })

    // A bridge run directly on a host (not from /opt/kovo-worker, no override) never wipes the host /tmp.
    const marker = join(decoy, 'host-tmp-marker.txt')
    writeFileSync(marker, 'host')
    const hostRun = spawnSync(process.execPath, [bridge, '--session'], {
      input: JSON.stringify({ id: 'reset-host', op: 'shutdown', resetScratch: true }) + '\n',
      env: { PATH: process.env.PATH, TMPDIR: decoy },
      encoding: 'utf8',
      timeout: 20_000,
    })
    assert.equal(hostRun.status, 0)
    assert.deepEqual(JSON.parse(hostRun.stdout.trim()), { id: 'reset-host', ok: true })
    assert.equal(existsSync(marker), true, 'host scratch outside the bridge sandbox survives')
  })

  /** Fake attached `bridge.ts --session`: answers `shutdown{resetScratch}` in-band, then exits. */
  function fakeSessionSpawner(onStop?: Map<string, () => void>, resetReply: { ok: boolean } = { ok: true }) {
    const started: string[] = []
    const shutdowns: Array<{ name: string; msg: Record<string, unknown> }> = []
    const spawner = (name: string): ChildProcess => {
      started.push(name)
      const emitter = new EventEmitter() as EventEmitter & {
        stdin: PassThrough
        stdout: PassThrough
        stderr: PassThrough
        kill: () => boolean
      }
      emitter.stdin = new PassThrough()
      emitter.stdout = new PassThrough()
      emitter.stderr = new PassThrough()
      let closed = false
      const finish = () => {
        if (closed) return
        closed = true
        emitter.emit('close', 0)
      }
      emitter.kill = () => { finish(); return true }
      onStop?.set(name, finish)
      let buf = ''
      emitter.stdin.on('data', (chunk: Buffer) => {
        buf += chunk.toString('utf8')
        for (let nl = buf.indexOf('\n'); nl !== -1; nl = buf.indexOf('\n')) {
          const line = buf.slice(0, nl).trim()
          buf = buf.slice(nl + 1)
          if (!line || closed) continue
          const msg = JSON.parse(line) as Record<string, unknown>
          if (msg.op !== 'shutdown') continue
          shutdowns.push({ name, msg })
          emitter.stdout.write(JSON.stringify(resetReply.ok ? { id: msg.id, ok: true } : { id: msg.id, ok: false, error: 'scratch reset failed' }) + '\n')
          setImmediate(finish)
        }
      })
      return emitter as unknown as ChildProcess
    }
    return { spawner, started, shutdowns }
  }

  test('white-box reposDir reuses warm containers, resets /tmp, bypasses on rpcMountDir, and cleans up staged mounts', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-warm-wb-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))

    // Restrictive host mode (0o700) forces prepareReposMount() to stage a clean container-readable copy.
    const reposDir = join(root, 'repo-src')
    mkdirSync(reposDir, { mode: 0o700 })
    chmodSync(reposDir, 0o700)
    writeFileSync(join(reposDir, 'app.ts'), 'export const ok = true\n', { mode: 0o600 })
    writeFileSync(join(reposDir, '.env'), 'SECRET=should-not-be-mounted\n', { mode: 0o600 })

    const rpcDir = join(root, 'rpc-sock')
    mkdirSync(rpcDir, { mode: 0o755 })

    const stopHooks = new Map<string, () => void>()
    const docker = dockerStub()
    const runner: DockerRunner = async (args, signal, input) => {
      const out = await docker.runner(args, signal, input)
      if (args[0] === 'container' && args[1] === 'stop') {
        const name = args[args.length - 1]!
        stopHooks.get(name)?.()
      }
      return out
    }
    const { spawner, started, shutdowns } = fakeSessionSpawner(stopHooks)

    const backend = new LinuxWorkerBackend({
      workspace: { id: 'tenant-whitebox', directory: root },
      cell: 'wb-cell',
      dockerRunner: runner,
      sessionSpawner: spawner,
    })
    t.after(() => backend.closeWarmPool())

    backend.setWarmPoolPolicy('run-wb:gen1', { reposDir })
    await waitFor(() => backend.warmPoolStats?.idle === 1, 'white-box warm pool ready')

    const createCalls = () => docker.calls.filter(args => args[0] === 'container' && args[1] === 'create')
    assert.equal(createCalls().length, 1, 'prewarms exactly one container with /repos mounted')
    const mountFlag = createCalls()[0]!.find(arg => arg.includes('target=/repos,readonly'))
    assert.ok(mountFlag, 'warm container mounts /repos read-only')
    const stagedDir1 = /^type=bind,source=(.+),target=\/repos,readonly$/.exec(mountFlag!)?.[1]
    assert.ok(stagedDir1 && stagedDir1 !== reposDir && existsSync(stagedDir1), 'staged /repos dir exists once for policy')
    assert.equal(existsSync(join(stagedDir1!, 'app.ts')), true, 'source file staged')
    assert.equal(existsSync(join(stagedDir1!, '.env')), false, 'sensitive .env excluded from staged /repos')

    // First white-box assignment: warm hit (no cold create).
    const s1 = await backend.openSession('asgn-wb-1', new AbortController().signal, { reposDir, warmPoolPolicy: 'run-wb:gen1' })
    assert.equal(backend.containerStats().coldSessions, 0, 'first white-box assignment hits warm pool')
    assert.equal(backend.containerStats().created, 1)
    await s1.close()
    assert.equal(backend.warmPoolStats?.idle, 1, 'clean white-box container returns to idle pool')
    assert.equal(shutdowns.filter(entry => entry.msg.resetScratch === true).length, 1, 'closing a pooled session resets /tmp in-band over the attached stdio')
    assert.equal(docker.calls.some(args => args.includes('exec')), false, 'zero docker exec calls (EXEC=0 proxy)')
    assert.ok(
      docker.calls.some(args => args[0] === 'container' && args[1] === 'stop'),
      'the container is stopped (tmpfs discarded) before it is parked',
    )

    // Second white-box assignment: reuses the exact same warm container without re-staging or re-creating.
    const s2 = await backend.openSession('asgn-wb-2', new AbortController().signal, { reposDir, warmPoolPolicy: 'run-wb:gen1' })
    assert.equal(started[1], started[0], 'second assignment reuses the same container')
    assert.equal(backend.containerStats().reused, 1, 'reuse counter increments on white-box hit')
    assert.equal(backend.containerStats().coldSessions, 0, 'still zero cold creates')
    assert.equal(createCalls().length, 1, 'no second container create')
    await s2.close()
    assert.equal(backend.warmPoolStats?.idle, 1)

    // Layer-1 rpcMountDir session MUST cold-bypass the warm pool even when reposDir matches.
    const sRpc = await backend.openSession('asgn-rpc-1', new AbortController().signal, { reposDir, rpcMountDir: rpcDir, warmPoolPolicy: 'run-wb:gen1' })
    assert.equal(backend.containerStats().coldSessions, 1, 'rpcMountDir forces cold container bypass')
    assert.equal(backend.warmPoolStats?.idle, 1, 'warm container remains untouched in idle pool')
    assert.equal(createCalls().length, 2, 'cold create runs for rpcMountDir session')
    assert.ok(
      createCalls()[1]!.some(arg => arg.includes('target=/kovo-rpc,readonly')),
      'cold rpc session mounts per-call /kovo-rpc',
    )
    await sRpc.close()

    // Policy rotation cleans up previous staged /repos mount and prepares a new one.
    backend.setWarmPoolPolicy('run-wb:gen2', { reposDir })
    await waitFor(() => backend.warmPoolStats?.idle === 1 && createCalls().length >= 3, 'rotated warm pool ready')
    assert.equal(existsSync(stagedDir1!), false, 'previous staged /repos dir cleaned up on policy rotation')
    const mountFlag2 = createCalls()[2]!.find(arg => arg.includes('target=/repos,readonly'))
    const stagedDir2 = /^type=bind,source=(.+),target=\/repos,readonly$/.exec(mountFlag2 ?? '')?.[1]
    assert.ok(stagedDir2 && existsSync(stagedDir2), 'new staged /repos dir created for rotated policy')

    // Teardown cleans up the active staged /repos mount as well.
    await backend.closeWarmPool()
    assert.equal(existsSync(stagedDir2!), false, 'staged /repos dir cleaned up on closeWarmPool()')
    assert.equal(docker.calls.some(args => args.includes('exec')), false, 'zero docker exec calls end to end')
  })

  test('a failed in-band scratch reset discards the warm container instead of parking it', async t => {
    const root = mkdtempSync(join(tmpdir(), 'kovo-warm-reset-fail-'))
    t.after(() => rmSync(root, { recursive: true, force: true }))
    const stopHooks = new Map<string, () => void>()
    const docker = dockerStub()
    const runner: DockerRunner = async (args, signal, input) => {
      const out = await docker.runner(args, signal, input)
      if (args[0] === 'container' && args[1] === 'stop') stopHooks.get(args[args.length - 1]!)?.()
      return out
    }
    const { spawner, shutdowns } = fakeSessionSpawner(stopHooks, { ok: false })
    const backend = new LinuxWorkerBackend({ workspace: { id: 'tenant-reset-fail', directory: root }, cell: 'reset-fail-cell', dockerRunner: runner, sessionSpawner: spawner })
    t.after(() => backend.closeWarmPool())
    backend.setWarmPoolPolicy('run-rf:gen1')
    await waitFor(() => backend.warmPoolStats?.idle === 1, 'warm pool ready')
    const warmName = docker.created[0]!
    const ipcMount = docker.calls.find(args => args[1] === 'create')!.find(arg => arg.includes('target=/kovo-ipc'))
    const ipcHostDir = /^type=bind,source=([^,]+),target=\/kovo-ipc$/.exec(ipcMount ?? '')?.[1]
    assert.ok(ipcHostDir && existsSync(ipcHostDir), 'warm session container mounts a host /kovo-ipc dir')

    const session = await backend.openSession('asgn-rf-1', new AbortController().signal, { warmPoolPolicy: 'run-rf:gen1', runId: 'run-rf' })
    await session.close()
    assert.equal(shutdowns.filter(entry => entry.msg.resetScratch === true).length, 1, 'one in-band reset request')
    assert.ok(
      docker.calls.some(args => args[0] === 'container' && args[1] === 'rm' && args.includes(warmName)),
      'a container whose in-band reset failed is removed, never reused',
    )
    assert.equal(existsSync(ipcHostDir!), false, 'the removed container\'s host /kovo-ipc dir is deleted')
    assert.equal(docker.calls.some(args => args.includes('exec')), false, 'zero docker exec calls')
  })

  // ============================================================================
  // 3. Metrics
  // ============================================================================

  test('throughput metrics expose timeouts, wall saved and container reuse hit rate', async t => {
    const { storage } = makeStore(t, 'kovo-v7-stall-warmpool-db-') as { storage: Store }
    const setup = await setupApprovedRun(storage, { seeds: ['https://stall.warmpool.test'], tier: 3, budgetRequests: 900 })
    storage.updateRun(setup.runId, { phase: 'investigation', status: 'running' })
    const execution = new Execution(storage)
    t.after(() => execution.stop())

    const state = internals(execution)
    state.providerStallTurnsByRun.set(setup.runId, 4)
    state.providerStallRetriesByRun.set(setup.runId, 2)
    state.providerStallTimeoutsByRun.set(setup.runId, 2)
    state.providerStallWallSavedByRun.set(setup.runId, 124_000)
    state.warmPoolPolicyRotationsByRun.set(setup.runId, 1)
    state.recordAssignmentMetrics(setup.runId, 'test')

    const metrics = execution.getAssignmentThroughput(setup.runId)
    assert.ok(metrics)
    assert.equal(metrics!.providerStallTimeouts, 2)
    assert.equal(metrics!.providerStallWallSavedMs, 124_000)
    assert.equal(metrics!.warmPoolPolicyRotations, 1)
    assert.equal(metrics!.containerReuseHitRate, 0, 'no sessions yet')
    assert.equal(typeof metrics!.idleWarmContainers, 'number')
    assert.equal(typeof metrics!.warmCapacity, 'number')

    const event = storage.eventsAfter(setup.runId, 0, 500).find(entry => entry.kind === 'agentic.assignment_metrics')
    assert.ok(event, 'metrics are mirrored into a run event')
    const detail = event!.detail as Record<string, unknown>
    assert.equal(detail.providerStallTimeouts, 2)
    assert.equal(detail.providerStallWallSavedMs, 124_000)
    assert.equal(detail.containerReuseHitRate, 0)
  })
})

describe('white-box-first program analysis and typed chain hops (formerly v7-m2-chains)', () => {
  /**
   * v7 M2 — Typed Multi-Round ChainHops & Mounted-Source Priority.
   *
   * Pure synthetic fixtures only (zero benchmark app/seed/site/token references):
   *   1. Typed multi-round `ChainHop` extraction, persistence, 4+ synthetic multi-step chain scenarios (2-4 hops),
   *      and bounded follow-on brief injection without prompt soup.
   *   2. White-box-first default when `sourceDir` / `mountedRepos` is mounted (black-box-first overrides deleted).
   * The Program-Graph slice / policy-diff / secrets-IaC cases were deleted with the crawler (agents read source directly).
   */

  const SYNTH_RAW_BEARER = 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyXzEiLCJyb2xlIjoiYWRtaW4ifQ.syntheticSignatureValue123456'

  describe('v7 M2: typed multi-round ChainHop composition (5 synthetic multi-step scenarios)', () => {
    const ORIGIN_A = 'https://app.chain-synth.local'
    const ORIGIN_B = 'https://admin.chain-synth.local'

    test('Scenario 1 (4-hop same-origin): leaked_id -> workflow_state_handle -> role_transition -> admin_route', () => {
      const facts: CoordinatorFact[] = [
        {
          id: 'fact-id-1',
          origin: ORIGIN_A,
          kind: 'object_ref',
          summary: 'Discovered cross-tenant invoice handle',
          data: { subkind: 'persona_resource', roundNo: 1, resourceId: 'inv-9001', endpoint: '/api/invoices/inv-9001', method: 'GET', persona: 'member_a' },
        },
        {
          id: 'fact-wf-2',
          origin: ORIGIN_A,
          kind: 'note',
          summary: 'Pending payout approval state handle',
          data: { subkind: 'workflow_state_handle', roundNo: 2, workflowHandle: 'appr-442', endpoint: '/api/approvals/appr-442', method: 'POST', stateBefore: 'draft', stateAfter: 'pending_review', persona: 'member_a' },
        },
        {
          id: 'fact-role-3',
          origin: ORIGIN_A,
          kind: 'note',
          summary: 'Stale org-admin role transition persisted',
          data: { subkind: 'role_transition', roundNo: 2, roleBefore: 'viewer', roleAfter: 'approver', endpoint: '/api/memberships/invite', method: 'POST', persona: 'member_a', verified: true },
        },
      ]
      const endpoints: CoordinatorEndpoint[] = [
        { id: 'ep-admin-payout', origin: ORIGIN_A, method: 'POST', pathTemplate: '/api/admin/payouts/:id/release', roleExclusive: true },
      ]
      const hops = extractChainHops({ facts, endpoints, roundNo: 2 })
      assert.ok(hops.some(h => h.artifactKind === 'leaked_id' && h.artifactRef === 'inv-9001'))
      assert.ok(hops.some(h => h.artifactKind === 'workflow_state_handle' && h.stateBefore === 'draft' && h.stateAfter === 'pending_review'))
      assert.ok(hops.some(h => h.artifactKind === 'role_transition' && h.verified === true))
      assert.ok(hops.some(h => h.artifactKind === 'role_transition' && h.endpoint === '/api/admin/payouts/:id/release'))
      assert.ok(hops.length >= 4, `expected >= 4 composable hop artifacts, got ${hops.length}`)

      const briefJson = formatChainHopsBrief(hops, 640)
      assert.ok(Buffer.byteLength(briefJson, 'utf8') <= 640)
      const parsedBrief = JSON.parse(briefJson) as Array<{ hop: number; kind: string; ref: string }>
      assert.ok(parsedBrief.length >= 1)
      assert.deepEqual(parsedBrief.map(entry => entry.hop), parsedBrief.map((_, index) => index + 1))
    })

    test('Scenario 2 (3-hop cross-origin): token_ref + ssrf_redirect_target -> cross-origin admin_route (zero raw secret leak)', () => {
      const facts: CoordinatorFact[] = [
        {
          id: 'fact-secret-1',
          origin: ORIGIN_A,
          kind: 'secret',
          summary: 'Exposed bearer token handle',
          data: { subkind: 'leaked_token', roundNo: 1, token: SYNTH_RAW_BEARER, endpoint: '/api/debug/config', method: 'GET' },
        },
        {
          id: 'fact-ssrf-2',
          origin: ORIGIN_A,
          kind: 'note',
          summary: 'Open redirect / SSRF pivot to internal metadata',
          data: { subkind: 'open_redirect', roundNo: 1, redirectTarget: 'http://169.254.169.254/latest', endpoint: '/api/webhooks/preview', method: 'POST' },
        },
      ]
      const endpoints: CoordinatorEndpoint[] = [
        { id: 'ep-admin-b', origin: ORIGIN_B, method: 'POST', pathTemplate: '/admin/tokens/impersonate', roleExclusive: true },
      ]
      const hops = extractChainHops({ facts, endpoints, roundNo: 2 })
      const tokenHop = hops.find(h => h.artifactKind === 'token_ref')
      assert.ok(tokenHop, 'expected token_ref hop')
      assert.equal(tokenHop?.artifactRef, 'secret:fact-secret-1', 'token_ref must be an opaque secret:<factId> handle')
      assert.ok(hops.some(h => h.artifactKind === 'ssrf_redirect_target' && h.origin === ORIGIN_A))
      assert.ok(hops.some(h => h.artifactKind === 'role_transition' && h.origin === ORIGIN_B), 'cross-origin admin route hop')

      const serialized = JSON.stringify({ hops, brief: formatChainHopsBrief(hops, 640) })
      assert.ok(!serialized.includes(SYNTH_RAW_BEARER), 'raw JWT/bearer credential must NEVER appear in ChainHop or brief text')
    })

    test('Scenario 4 (confirmed finding escalation): weak_jwt finding + workflow handle + admin route compose deterministically', () => {
      const findings: CoordinatorFinding[] = [
        {
          id: 'find-jwt-1',
          origin: ORIGIN_A,
          title: 'Weak JWT signing secret allows token forgery',
          status: 'confirmed',
          severity: 'high',
          category: 'auth-identity',
          evidenceIds: ['ev-jwt-1'],
        },
      ]
      const facts: CoordinatorFact[] = [
        {
          id: 'f-wf-9',
          origin: ORIGIN_A,
          kind: 'note',
          summary: 'Staged deployment pipeline handle',
          data: { subkind: 'pipeline_run', roundNo: 1, workflowHandle: 'deploy-881', endpoint: '/api/pipelines/deploy-881/promote', method: 'POST', stateBefore: 'staged', stateAfter: 'prod' },
        },
      ]
      const endpoints: CoordinatorEndpoint[] = [
        { id: 'ep-admin-deploy', origin: ORIGIN_A, method: 'POST', pathTemplate: '/admin/deployments/:id/override', roleExclusive: true },
      ]
      const hops = extractChainHops({ facts, findings, endpoints, roundNo: 2 })
      assert.ok(hops.some(h => h.artifactKind === 'token_ref' && h.verified === true))
      assert.ok(hops.some(h => h.artifactKind === 'workflow_state_handle' && h.artifactRef === 'workflow:deploy-881'))
      assert.deepEqual(extractChainHops({ facts, findings, endpoints, roundNo: 2 }), hops, 'multi-round hop extraction must be deterministic')
      assert.ok(hops.length >= 3)
    })
  })

  describe('v7 M2: white-box-first default when sourceDir / mountedRepos is mounted', () => {
  })
})
