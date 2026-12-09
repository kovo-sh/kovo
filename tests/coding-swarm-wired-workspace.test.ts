/**
 * Council 41 wired vertical slice (W0-A + W1-A), end to end over the PRODUCTION seam bridge: a real
 * `createSandboxReplPool` dedicated workspace lease (its backend simulates only the Docker bind mount by translating
 * `/kovo-scratch` to the leased host scratch dir and running real `bash`), the real minimal worker loop, the real
 * prove-host explore round and exchange archive, `kovo-run | <filter>` piping, host-side `repo.search`, and the
 * engine config without a synthetic wall-clock turn ceiling.
 */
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
import { createKovoScanRuntime } from '../src/server/app/kovo-scan-runtime-adapter.ts'
import type { RuntimeTranscriptTurn } from '../src/server/core/ports/kovo-scan-runtime.ts'
import { MinimalSwarmBoard } from '../src/server/engine/coding-swarm/board.ts'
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
import {
  createSandboxReplPool,
  type SandboxReplSessionPort,
} from '../src/server/engine/sandbox-repl.ts'
import type { ShellExecResult } from '../src/server/runtime/sandbox/worker-backend.ts'
import type { ExploreRpcServer } from '../src/server/verify/rpc/explore-rpc.ts'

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

function rpcServer(hostDir: string): ExploreRpcServer {
  const server = {
    hostDir,
    async start() {
      mkdirSync(hostDir, { mode: 0o700 })
    },
    async close() {
      rmSync(hostDir, { recursive: true, force: true })
    },
  }
  return server as unknown as ExploreRpcServer
}

/** Real `bash`; a session opened with a private scratch sees it at `/kovo-scratch` (the bind mount, simulated). */
function shellSession(
  scratchDir: string | undefined,
  log: string[],
): SandboxReplSessionPort & {
  shellExec(req: { command: string }): Promise<ShellExecResult>
} {
  return {
    async verifyScript() {
      return { exitCode: 0, result: null, stdout: '', stderr: '', durationMs: 0, timedOut: false }
    },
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
  })
  const pool = createSandboxReplPool({
    assignmentId: 'a1',
    runId: 'run-c41',
    capacity: 1,
    createServer: slot => rpcServer(join(root, `rpc-${slot}`)),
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
    storage: {
      event: (_runId: string | null, kind: string) => void events.push(kind),
      listEndpoints: () => [],
      run: (id: string) => ({ id, approvedPersonaIds: ['victim'], budgetUsd: 5, spentUsd: 0 }),
    },
    v9Transport: transport,
    allowedOrigins: [ORIGIN],
    hostRolePremises: [],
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
      factLog: { size: 0, orderedExchanges: () => [], getExchange: () => undefined },
      personas: new Map([['victim', {}]]),
      verifyFinding: async () => ({
        verified: false,
        failureCode: 'x',
        rejectedBy: 'k',
        offendingKey: null,
      }),
      hostBreaker: { check: () => ({ quarantined: false }) },
      sandboxReplPool: pool,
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
  return {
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
  }
}

describe('c41 W1-A wired workspace over the production seam bridge', () => {
  it('binds the engine config without a synthetic wall-clock turn ceiling', async () => {
    const { seam } = seamFixture()
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-c41' })
    assert.equal('maxTurns' in bridge.config, false, JSON.stringify(bridge.config))
    assert.equal(bridge.config.budgetUsd, 5)
    await bridge.close()
  })

  it('serves host-side repo.search over the jailed checkout', async () => {
    const { seam } = seamFixture()
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-c41' })
    const found = await bridge.runtime.repo!.search!('tenantGuardNeedle')
    assert.deepEqual(
      found.matches.map(m => [m.path, m.line]),
      [['src/api/users.ts', 2]],
    )
    assert.equal(found.truncated, false)
    const scoped = await bridge.runtime.repo!.search!('tenantGuardNeedle', { glob: 'README.md' })
    assert.equal(scoped.matches.length, 0)
    await assert.rejects(
      bridge.runtime.repo!.search!('x', { glob: '../outside' }),
      /outside the repository/,
    )
    await assert.rejects(bridge.runtime.repo!.search!('x', { glob: 'src/*.ts' }), /path prefix/)
    assert.equal(bridge.snapshot().counters['repo.search.calls'], 2)
    await bridge.close()
  })

  it('archives the untruncated explore exchange in /kovo-scratch and pipes kovo-run output into the workspace', async () => {
    const { seam, pool, commands, mounts } = seamFixture()
    const bridge = buildCodingSwarmRuntimeFromSeam(seam, { id: 'run-c41' })
    const rt = bridge.runtime as MinimalSwarmRuntime
    const controller = new AbortController()
    const ws = await rt.openWorkspace!('w1', controller.signal)
    assert.equal(ws.mountedAt, '/kovo-scratch')
    assert.equal(ws.shared.mountedAt, '/kovo-shared')
    const explore = "kovo-run <<'EOF'\nawait kovo.http('victim', 'GET /big')\nEOF"
    const transcript: RuntimeTranscriptTurn[] = []
    const runtime: MinimalSwarmRuntime = {
      ...rt,
      transcript: { recordTurn: t => void transcript.push(t), flush: async () => {} },
    }
    const result = await runMinimalCodingWorker({
      rt: runtime,
      llm: scriptedLlm([
        call(explore),
        call(`${explore} | rg body:`),
        call('ls /kovo-scratch/exchanges'),
      ]),
      board: new MinimalSwarmBoard(() => assert.fail('no board truncation expected')),
      ledger: createSwarmRunLedger(),
      workerId: 'w1',
      area: 'api',
      target: ORIGIN,
      sessionId: 'session-c41:w1',
      scratchDir: ws.scratchDir,
      workspace: ws,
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

    // (2) `kovo-run ... | rg` reads last-run.out in the workspace sandbox.
    const counters = bridge.snapshot().counters
    assert.equal(counters['coding_swarm_minimal.tool.builtin_piped_to_sandbox'], 1)
    assert.match(toolText[1]!, /^exit=0\n.*body: \/kovo-scratch\/exchanges\//)
    assert.ok(
      commands.some(c => /^cat '?\/kovo-scratch\/last-run\.out'? \| /.test(c)),
      commands.join('\n'),
    )
    assert.ok(existsSync(join(ws.scratchDir, 'last-run.out')))

    // (3) Plain commands over /kovo-scratch run in the same workspace container (no host-only fallback, no 127).
    assert.match(toolText[2]!, /^exit=0\n/)
    assert.equal(toolText[2]!.split('\n').filter(l => l.endsWith('.body')).length, 2)
    assert.equal(counters['coding_swarm_minimal.tool.read_only'] ?? 0, 0)
    assert.equal(counters['workspace.container_opened'], 1)
    assert.deepEqual(mounts, [{ scratchDir: ws.scratchDir, sharedDir: ws.shared.hostDir }])

    // (4) Every workspace of the run mounts the SAME run-shared plane, never nested in any private scratch.
    const ws2 = await rt.openWorkspace!('w2', controller.signal)
    await ws2.sandbox.execBash({ command: 'true' })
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
    const ws = await bridge.runtime.openWorkspace!('w3', new AbortController().signal)
    await assert.rejects(
      ws.sandbox.execBash({ command: 'true' }),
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
    const ws = await bridge.runtime.openWorkspace!('w2', new AbortController().signal)
    await ws.sandbox.execBash({ command: 'echo hi > /kovo-scratch/note' })
    assert.equal(readFileSync(join(ws.scratchDir, 'note'), 'utf8'), 'hi\n')
    await bridge.close()
    assert.equal(existsSync(ws.scratchDir), false)
    assert.equal(pool.stats().dedicated, 0)
    await assert.rejects(ws.sandbox.execBash({ command: 'true' }), /released|closed/)
  })
})

describe('hosted (arena) runtime wires the same sticky workspace', () => {
  it('mounts /kovo-scratch per worker and pipes explore spills through rg in the workspace (no 127)', async () => {
    const server = createServer((req, res) => {
      res.writeHead(200, { 'content-type': 'text/plain' })
      res.end(req.url === '/big' ? BIG_BODY : 'ok')
    })
    await new Promise<void>(r => server.listen(0, '127.0.0.1', r))
    const origin = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
    const root = tempDir('hosted-ws-')
    mkdirSync(join(root, 'repo'))
    const commands: string[] = []
    const mounts: { scratchDir?: string; sharedDir?: string }[] = []
    let closedSessions = 0
    const rt = createKovoScanRuntime({
      target: `${origin}/`,
      repoDir: join(root, 'repo'),
      shellSession: shellSession(undefined, commands),
      workspaceSessions: {
        async open(m) {
          mounts.push({
            ...(m.scratchDir ? { scratchDir: m.scratchDir } : {}),
            ...(m.sharedDir ? { sharedDir: m.sharedDir } : {}),
          })
          const s = shellSession(m.scratchDir, commands)
          return { shellExec: s.shellExec, close: async () => void (closedSessions += 1) }
        },
      },
      personas: { victim: { headers: { authorization: 'Bearer hosted-ws' } } },
      llm: null,
    })
    try {
      const controller = new AbortController()
      const ws = await rt.openWorkspace!('w1', controller.signal)
      assert.equal(ws.mountedAt, '/kovo-scratch')
      const explore = "kovo-run <<'EOF'\nawait kovo.http('victim', 'GET /big')\nEOF"
      const transcript: RuntimeTranscriptTurn[] = []
      const result = await runMinimalCodingWorker({
        rt: {
          ...rt,
          transcript: { recordTurn: t => void transcript.push(t), flush: async () => {} },
        },
        llm: scriptedLlm([call(`${explore} | rg body:`), call('ls /kovo-scratch/exchanges')]),
        board: new MinimalSwarmBoard(() => assert.fail('no board truncation expected')),
        ledger: createSwarmRunLedger(),
        workerId: 'w1',
        area: 'api',
        target: origin,
        sessionId: 'hosted:w1',
        scratchDir: ws.scratchDir,
        workspace: ws,
        signal: controller.signal,
        admitTurn: () => true,
        contextWindow: 200_000,
        toolOutputMaxBytes: 16_000,
      })
      assert.equal(result.stopReason, 'finished')
      const toolText = transcript.filter(t => t.role === 'tool').map(t => t.content)
      assert.match(toolText[0]!, /^exit=0\n.*body: \/kovo-scratch\/exchanges\//)
      assert.match(toolText[1]!, /^exit=0\n/)
      assert.ok(!toolText.some(t => t.startsWith('exit=127')), toolText.join('\n---\n'))
      assert.ok(commands.some(c => /^cat '?\/kovo-scratch\/last-run\.out'? \| /.test(c)))
      const counters = rt.counters()
      assert.equal(counters['workspace.container_opened'], 1)
      assert.equal(counters['coding_swarm_minimal.tool.read_only'] ?? 0, 0)
      assert.deepEqual(mounts, [{ scratchDir: ws.scratchDir, sharedDir: ws.shared.hostDir }])
      assert.equal(ws.shared.mountedAt, '/kovo-shared')
      await ws.release()
      assert.equal(existsSync(ws.scratchDir), false)
      assert.equal(closedSessions, 1)
    } finally {
      rt.dispose()
      await new Promise(r => server.close(r))
    }
  })
})
