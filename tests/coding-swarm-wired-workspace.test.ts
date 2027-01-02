/**
 * Wired workspace vertical slice, end to end over the PRODUCTION seam bridge: a real
 * `createWorkerShellPool` dedicated workspace lease (its backend simulates only the Docker bind mount by translating
 * `/kovo-scratch` to the leased host scratch dir and running real `bash`), the real minimal worker loop, the real
 * prove-host explore round and exchange archive, `kovo-run | <filter>` piping, and the
 * engine config without a synthetic wall-clock turn ceiling.
 */
import { openProvisioned } from './helpers/inert-scan-runtime-ports.ts'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { isAbsolute, join, relative } from 'node:path'
import { after, describe, it } from 'node:test'
import { liveHostRuntime } from '../src/server/core/fx/host-runtime.ts'
import type { RuntimeTranscriptTurn } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import { buildCodingSwarmRuntimeFromSeam } from '../src/server/engine/coding-swarm/index.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import type {
  EngineHttpRequest,
  EngineHttpResponse,
} from '../src/server/engine/engine-contracts.ts'
import type { V9Option7ExecutionSeam } from '../src/server/engine/index.ts'
import { HostFactLog } from '../src/server/host-fact-log.ts'
import {
  createWorkerShellPool,
  type WorkerShellSession,
} from '../src/server/engine/worker-shell-pool.ts'
import { testCredentialFingerprint } from './helpers/prove-host-test-ports.ts'
import { NO_FRONTIER_STORE, ZERO_SEAM_METRICS } from './helpers/seam-test-factory.ts'
import { endsByTask } from './helpers/ends-by-task.ts'
import { SOURCE_REPO_DIR } from './helpers/source-repo.ts'
import { ok as served } from '../src/server/core/fx/result.ts'

const ORIGIN = 'http://app.test:8080'
const BIG_BODY = `HEAD-MARK\n${'y'.repeat(150_000)}\nTAIL-MARK`
const dirs: string[] = []
after(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true })
})
const tempDir = (prefix: string): string => {
  const d = mkdtempSync(join(tmpdir(), prefix))
  dirs.push(d)
  return d
}

/** Real `bash`; a session opened with a private scratch sees it at `/kovo-scratch` (the bind mount, simulated). */
function shellSession(scratchDir: string | undefined, log: string[]): WorkerShellSession {
  return {
    async close() {},
    async shellExec(req) {
      log.push(req.command)
      const command = scratchDir ? req.command.replaceAll('/kovo-scratch', scratchDir) : req.command
      const r = spawnSync('bash', ['-c', command], { encoding: 'utf8', timeout: 2_000 })
      const stdout = r.stdout ?? ''
      const stderr = r.stderr ?? ''
      return {
        exitCode: r.status ?? 1,
        signal: r.signal ?? null,
        timedOut: false,
        durationMs: 1,
        stdout,
        stderr,
        totalBytes: Buffer.byteLength(stdout + stderr),
        truncated: false,
      }
    },
  }
}

function seamFixture(opts: { failMountedStarts?: number } = {}) {
  const root = tempDir('c41-w1a-')
  const repoDir = join(root, 'repo')
  mkdirSync(join(repoDir, 'src', 'api'), { recursive: true })
  writeFileSync(
    join(repoDir, 'src', 'api', 'users.ts'),
    'export const a = 1\n// tenantGuardNeedle here\n',
  )
  writeFileSync(join(repoDir, 'README.md'), 'nothing to see\n')
  const events: string[] = []
  const commands: string[] = []
  const mounts: { scratchDir?: string; sharedDir?: string }[] = []
  let n = 0
  let failures = opts.failMountedStarts ?? 0
  const transport = async (req: EngineHttpRequest): Promise<EngineHttpResponse> => ({
    status: 200,
    exchangeId: `ex-${++n}`,
    headers: { 'content-type': 'text/plain' },
    bodyText: req.path === '/big' ? BIG_BODY : 'ok',
    // A persona hop carries the broker's credential attestation, exactly as live egress forwards it.
    ...(req.principalId
      ? { credentialFingerprint: testCredentialFingerprint(req.principalId) }
      : {}),
  })
  const pool = createWorkerShellPool({
    assignmentId: 'a1',
    runId: 'run-c41',
    reposDir: SOURCE_REPO_DIR,
    capacity: 1,
    onCloseFailed: error => assert.fail(`unexpected close failure: ${String(error)}`),
    onSlowStart: () => undefined,
    backend: {
      async openSession(_id, _signal, options) {
        if (options.scratchDir && failures-- > 0)
          throw new Error('simulated container start failure')
        mounts.push({
          ...(options.scratchDir ? { scratchDir: options.scratchDir } : {}),
          ...(options.sharedDir ? { sharedDir: options.sharedDir } : {}),
        })
        return shellSession(options.scratchDir, commands)
      },
    },
  })
  const nowMs = Date.now()
  const seam = {
    hostRuntime: liveHostRuntime,
    v9FsSentinel: { kind: 'host_local_tmp', reason: 'loopback_fixture' },
    frontierStore: NO_FRONTIER_STORE,
    getMetrics: ZERO_SEAM_METRICS,
    storage: {
      event: (_runId: string | null, kind: string) => void events.push(kind),
      listEndpoints: () => [],
      run: (id: string) => ({ id, approvedPersonaIds: ['victim'], budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: async (req: EngineHttpRequest) => served(await transport(req)),
    allowedOrigins: [ORIGIN],
    principals: [
      {
        id: 'victim',
        tenantId: 'tenant-a',
        role: 'admin',
        privilegeTier: 'high',
        authState: 'active',
        multiTenant: false,
      },
    ],
    v9RepoDir: repoDir,
    // A short wall-clock window: the old bridge derived a synthetic `maxTurns` from it.
    deadlineMs: nowMs + 60_000,
    maxDurationMs: 60_000,
    swarmRuntime: {
      persistSwarmLead: () => {}, // no durable run board in this harness
      factLog: new HostFactLog(),
      personas: new Map([['victim', {}]]),
      hostBreaker: { check: () => ({ quarantined: false }) },
      workerShellPool: pool,
    },
    browser: null,
    transcript: { directory: root, sessionId: 'session-c41' },
  }
  return { seam: seam as unknown as V9Option7ExecutionSeam, pool, events, commands, mounts }
}

const call = (command: string): SwarmLlmResponse => ({
  text: '',
  toolCalls: [
    {
      id: `c-${command.length}`,
      type: 'function',
      function: { name: 'bash', arguments: JSON.stringify({ command }) },
    },
  ],
  finishReason: 'tool_calls',
  usage: { inputTokens: 10, cachedInputTokens: 0, outputTokens: 5, costUsd: 0 },
  model: 'mock',
})

function scriptedLlm(steps: readonly SwarmLlmResponse[]): SwarmLlmPort {
  let i = 0
  return endsByTask({
    model: 'mock',
    calls: () => i,
    spendUsd: () => 0,
    async complete() {
      const done: SwarmLlmResponse = {
        ...call(''),
        text: 'done',
        toolCalls: [],
        finishReason: 'stop',
      }
      return steps[i++] ?? done
    },
  })
}

describe('wired workspace over the production seam bridge', () => {
  it('binds the engine config without a synthetic wall-clock turn ceiling', async () => {
    const { seam } = seamFixture()
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-c41' })
    assert.equal('maxTurns' in bridge.config, false, JSON.stringify(bridge.config))
    assert.equal(bridge.config.budgetUsd, 5)
    await bridge.close()
  })

  it('archives the untruncated explore exchange in /kovo-scratch and stages kovo-run output for the workspace', async () => {
    const { seam, pool, commands, mounts } = seamFixture()
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-c41' })
    const rt = bridge.runtime as MinimalSwarmRuntime
    const controller = new AbortController()
    const ws = await openProvisioned(rt, 'w1', controller.signal)
    assert.equal(ws.mountedAt, '/kovo-scratch')
    assert.equal(ws.shared.mountedAt, '/kovo-shared')
    const explore = "kovo-run <<'EOF'\nawait kovo.user('victim').fetch('/big')\nEOF"
    const transcript: RuntimeTranscriptTurn[] = []
    const runtime: MinimalSwarmRuntime = {
      ...rt,
      transcript: { recordTurn: t => void transcript.push(t), flush: async () => {} },
    }
    const result = await runMinimalCodingWorker({
      role: { kind: 'subworker', duty: 'prover', brief: '' } as const,
      rt: runtime,
      llm: scriptedLlm([
        call(explore),
        call(explore),
        call('cat /kovo-scratch/last-run.out | rg body:'),
        call('ls /kovo-scratch/exchanges'),
      ]),
      board: new SwarmBoard(),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'api',
      target: ORIGIN,
      sessionId: 'session-c41:w1',
      scratchDir: ws.scratchDir,
      executionPlane: { kind: 'workspace', workspace: ws },
      runway: { kind: 'unbounded' },
      signal: controller.signal,
      admitTurn: () => true,
      contextWindow: 200_000,
      toolOutputMaxBytes: 16_000,
    })
    assert.equal(result.stopReason, 'finished')

    // (1) The explore exchange body is archived whole, far past the 100,000-byte mark, in the worker's scratch.
    const exchanges = join(ws.scratchDir, 'exchanges')
    const bodies = readdirSync(exchanges).filter(f => f.endsWith('.body'))
    assert.equal(bodies.length, 2, readdirSync(exchanges).join(','))
    for (const body of bodies) {
      assert.ok(statSync(join(exchanges, body)).size > 100_000)
      assert.ok(readFileSync(join(exchanges, body), 'utf8').endsWith('TAIL-MARK'))
    }
    const toolText = transcript.filter(t => t.role === 'tool').map(t => t.content)
    assert.match(toolText[0]!, /body: \/kovo-scratch\/exchanges\/\S+\.body/)
    assert.ok(
      !toolText.join('\n').includes(ws.scratchDir),
      'the model only ever sees container paths',
    )

    // (2) The full kovo-run output is staged as last-run.out: a workspace filter reads it in the sandbox.
    const counters = bridge.snapshot().counters
    assert.match(toolText[2]!, /^exit=0\n.*body: \/kovo-scratch\/exchanges\//)
    assert.ok(commands.includes('cat /kovo-scratch/last-run.out | rg body:'), commands.join('\n'))
    assert.ok(existsSync(join(ws.scratchDir, 'last-run.out')))

    // (3) Plain commands over /kovo-scratch run in the same workspace container (no host-only fallback, no 127).
    assert.match(toolText[3]!, /^exit=0\n/)
    assert.equal(toolText[3]!.split('\n').filter(l => l.endsWith('.body')).length, 2)
    assert.equal(counters['coding_swarm_minimal.tool.read_only'] ?? 0, 0)
    assert.equal(counters['workspace.container_opened'], 1)
    assert.deepEqual(mounts, [{ scratchDir: ws.scratchDir, sharedDir: ws.shared.hostDir }])

    // (4) Every workspace of the run mounts the SAME run-shared plane, never nested in any private scratch.
    const ws2 = await openProvisioned(rt, 'w2', controller.signal)
    await ws2.sandbox.execBash({ command: 'ls /kovo-scratch' })
    assert.deepEqual(ws2.shared, ws.shared)
    assert.deepEqual(mounts[1], { scratchDir: ws2.scratchDir, sharedDir: ws.shared.hostDir })
    const nested = (dir: string, root: string) => {
      const rel = relative(root, dir)
      return rel === '' || (!rel.startsWith('..') && !isAbsolute(rel))
    }
    for (const scratch of [ws.scratchDir, ws2.scratchDir]) {
      assert.ok(!nested(ws.shared.hostDir, scratch), `shared plane nested in ${scratch}`)
      assert.ok(!nested(scratch, ws.shared.hostDir), `${scratch} nested in the shared plane`)
    }
    assert.equal(bridge.snapshot().counters['workspace.shared_plane_prepared'], 1)

    // Deterministic disposal: release removes the container and the scratch dir.
    await ws.release()
    await ws2.release()
    assert.equal(existsSync(ws.scratchDir), false)
    assert.equal(pool.stats().dedicated, 0)
    assert.ok(existsSync(ws.shared.hostDir), 'the run-shared plane outlives a single workspace')
    await bridge.close()
    assert.equal(
      existsSync(ws.shared.hostDir),
      false,
      'an ephemeral shared plane is removed on dispose',
    )
  })

  it('surfaces a failed workspace container start and retries it on the next command', async () => {
    const { seam, mounts } = seamFixture({ failMountedStarts: 1 })
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-c41' })
    const ws = await openProvisioned(bridge.runtime, 'w3', new AbortController().signal)
    await assert.rejects(
      ws.sandbox.execBash({ command: 'ls /kovo-scratch' }),
      /simulated container start failure/,
    )
    const ok = await ws.sandbox.execBash({
      command: 'echo again > /kovo-scratch/n && cat /kovo-scratch/n',
    })
    assert.equal(ok.stdout, 'again\n')
    assert.equal(mounts.length, 1)
    const counters = bridge.snapshot().counters
    assert.equal(counters['workspace.lease_open_failed'], 1)
    assert.equal(counters['workspace.container_opened'], 2)
    await bridge.close()
    assert.equal(existsSync(ws.scratchDir), false)
  })

  it('bridge.close releases workspaces a worker never released', async () => {
    const { seam, pool } = seamFixture()
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-c41' })
    const ws = await openProvisioned(bridge.runtime, 'w2', new AbortController().signal)
    await ws.sandbox.execBash({ command: 'echo hi > /kovo-scratch/note' })
    assert.equal(readFileSync(join(ws.scratchDir, 'note'), 'utf8'), 'hi\n')
    await bridge.close()
    assert.equal(existsSync(ws.scratchDir), false)
    assert.equal(pool.stats().dedicated, 0)
    await assert.rejects(ws.sandbox.execBash({ command: 'true' }), /released|closed/)
  })
})
