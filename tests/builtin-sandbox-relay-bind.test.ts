/**
 * Builtin sandbox relay dispatcher binding (`SwarmWorkspace.bindBuiltinRelayDispatcher`): the seam workspace's relay
 * refuses every in-container `kovo-run` / `kovo-board` (exit 2, `usage_refused`) until a worker session binds its host
 * builtins, serves them through the same builtin table as a direct `bash` call while bound, and refuses again once the
 * session unbinds. Loopback only: real AF_UNIX frames from the generated shims under a real `bash`, with the shims'
 * `/kovo-scratch` container paths rewritten to the host scratch (the "mount").
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { RELAY_DIRNAME } from '../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import type { SwarmWorkspace } from '../src/server/engine/coding-swarm/run-artifacts.ts'
import { seamWorkspaceFields } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import { SwarmBoard } from '../src/server/engine/coding-swarm/swarm-board.ts'
import type { CodingSwarmToolHandlers } from '../src/server/engine/coding-swarm/tool-surface.ts'
import {
  createSwarmRunLedger,
  runMinimalCodingWorker,
  type MinimalSwarmRuntime,
  type SwarmLlmPort,
  type SwarmLlmRequest,
  type SwarmLlmResponse,
} from '../src/server/engine/coding-swarm/worker-loop.ts'
import { resolveRunScratchRoot } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { spawnDisposable } from './helpers/disposable.ts'
import { inertScanRuntimePorts } from './helpers/inert-scan-runtime-ports.ts'
import { testKernelPort } from './helpers/kernel-port-test-factory.ts'

const CONTAINER_SCRATCH = '/kovo-scratch'
const TARGET = 'http://app.test'

type Run = { readonly code: number | null; readonly out: string; readonly err: string }

/**
 * A sticky-container stand-in: every `shell_exec` runs a REAL `bash -c` on the host with the workspace's relay shims
 * copied to a host bin dir (container paths rewritten to the host scratch), first on `PATH` like in the container.
 */
function hostShell(t: TestContext, base: string) {
  const state = { scratch: '' }
  const hostBin = join(base, 'hostbin')
  // A short host "mount point" for the (deep) run scratch: the socket path must fit `sun_path`.
  const mount = join(base, 'm')
  const run = (command: string): Promise<Run> => {
    rmSync(hostBin, { recursive: true, force: true })
    mkdirSync(hostBin)
    rmSync(mount, { force: true })
    symlinkSync(state.scratch, mount)
    const shimDir = join(state.scratch, RELAY_DIRNAME, 'bin')
    for (const name of readdirSync(shimDir)) {
      const src = readFileSync(join(shimDir, name), 'utf8')
      writeFileSync(join(hostBin, name), src.replaceAll(CONTAINER_SCRATCH, mount))
      chmodSync(join(hostBin, name), 0o755)
    }
    const PATH = `${hostBin}:${dirname(process.execPath)}:/usr/bin:/bin`
    const { child } = spawnDisposable(t, 'bash', ['-c', command], {
      env: { PATH },
      stdio: ['ignore', 'pipe', 'pipe'],
      timeout: 4_000,
    })
    let out = ''
    let err = ''
    child.stdout?.on('data', (b: Buffer) => void (out += b.toString()))
    child.stderr?.on('data', (b: Buffer) => void (err += b.toString()))
    return new Promise(res => child.on('close', code => res({ code, out, err })))
  }
  const session = {
    shellExec: async (req: { command: string }) => {
      // The release-time scratch permission flush addresses the container mount: inert on the host.
      if (req.command.includes(`find ${CONTAINER_SCRATCH}`))
        return { exitCode: 0, stdout: '', stderr: '', truncated: false as const }
      const r = await run(req.command)
      return { exitCode: r.code ?? 1, stdout: r.out, stderr: r.err, truncated: false as const }
    },
  }
  return { state, run, session }
}

async function openSeamWorkspace(t: TestContext) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-relay-bind-')))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const counts: Record<string, number> = {}
  const bump = (name: string, delta = 1) => void (counts[name] = (counts[name] ?? 0) + delta)
  const shell = hostShell(t, base)
  const sandbox = createSeamSandbox({
    pool: {
      acquire: async () => ({ session: shell.session, release: async () => undefined }) as never,
    },
    bump,
    seedSharedPlane: () => undefined,
    runScratchDir: resolveRunScratchRoot(join(base, 'data'), 'run_relay_bind_0001', {}),
  })
  t.after(() => sandbox.dispose())
  // The live seam hands engines the coverage-observed copy: the binder must survive that wrapper.
  const fields = seamWorkspaceFields(
    { kind: 'docker_pool', sandbox },
    { observeSandbox: f => ({ ...f }) },
  )
  const ws = await fields.openWorkspace!('w1', new AbortController().signal)
  shell.state.scratch = ws.scratchDir
  return { ws, counts, shell }
}

function fakeHandlers(calls: string[]): CodingSwarmToolHandlers {
  return {
    kovoRun: async (argv, stdin) => {
      calls.push(`kovo-run ${argv.join(' ')} <${stdin ?? ''}>`)
      return { exitCode: 4, text: `served ${argv.join(',')} stdin=${stdin ?? ''}` }
    },
    kovoBoard: argv => {
      calls.push(`kovo-board ${argv.join(' ')}`)
      return { exitCode: 0, text: 'noted' }
    },
    shell: async () => assert.fail('the relay never reaches the shell handler'),
    counter: name => calls.push(`counter:${name}`),
  }
}

test('relay refuses before bind, serves the bound handlers (stdout / stderr / exit), refuses after unbind', async t => {
  const { ws, counts, shell } = await openSeamWorkspace(t)
  // The first command opens the sticky lease: relay socket + shims + capability token.
  const opened = await ws.sandbox.execBash({ command: 'true' })
  assert.equal(opened.exitCode, 0)
  assert.equal(counts['workspace.relay.opened'], 1)

  const before = await shell.run('kovo-run --prove bola')
  assert.equal(before.code, 2)
  assert.match(before.out, /kovo-run: host builtin; not served from inside the sandbox shell/)
  assert.equal(counts['workspace.relay.dispatch.usage_refused'], 1)

  const calls: string[] = []
  const unbind = ws.bindBuiltinRelayDispatcher(fakeHandlers(calls))
  assert.throws(
    () => ws.bindBuiltinRelayDispatcher(fakeHandlers([])),
    /already serves a bound session/,
  )
  const served = await shell.run(
    "kovo-run 'two words' <<'EOF'\nscript body\nEOF\necho \"exit=$?\"; echo side >&2; kovo-board note hi",
  )
  assert.equal(served.code, 0, served.err)
  assert.equal(served.out, 'served two words stdin=script body\nexit=4\nnoted\n')
  assert.equal(served.err, 'side\n')
  assert.deepEqual(calls, [
    'counter:tool.kovo_run',
    'kovo-run two words <script body\n>',
    'kovo-board note hi',
  ])
  assert.equal(counts['workspace.relay.dispatch.relay_builtin'], 2)

  unbind()
  unbind() // idempotent
  const after = await shell.run('kovo-board note late')
  assert.equal(after.code, 2)
  assert.match(after.out, /kovo-board: host builtin; not served from inside the sandbox shell/)
  assert.equal(calls.length, 3, 'an unbound session is never called again')
  assert.equal(counts['workspace.relay.dispatch.usage_refused'], 2)

  // A stale handle never unbinds a later session.
  const later: string[] = []
  ws.bindBuiltinRelayDispatcher(fakeHandlers(later))
  unbind()
  assert.equal((await shell.run('kovo-board note again')).code, 0)
  assert.deepEqual(later, ['kovo-board note again'])
  await ws.release()
})

const usage = { inputTokens: 10, cachedInputTokens: 0, outputTokens: 2, costUsd: 0 }
const reply = (text: string, command?: string): SwarmLlmResponse => ({
  text,
  toolCalls: command
    ? [
        {
          id: 'c0',
          type: 'function',
          function: { name: 'bash', arguments: JSON.stringify({ command }) },
        },
      ]
    : [],
  finishReason: command ? 'tool_calls' : 'stop',
  usage,
  model: 'mock',
})

function workerRuntime(ws: SwarmWorkspace): MinimalSwarmRuntime {
  return {
    ...inertScanRuntimePorts(),
    allowedOrigins: [TARGET],
    personas: [{ id: 'alice', authenticated: true, tenant: null, role: null }],
    broker: { send: async () => ({ status: 200, headers: {}, body: '{}' }), factLogCount: () => 0 },
    kernel: testKernelPort({
      prove: async input => ({ confirmed: false, oracle: input.oracle, reasonCode: 'no_diff' }),
      listOracles: () => ['bola'],
    }),
    vault: { listTemplates: () => [], listConcreteGets: () => [], roleDenialCount: () => 0 },
    surface: { read: () => null },
    repo: null,
    sandbox: ws.sandbox,
    transcript: { recordTurn: () => {}, flush: async () => {} },
    telemetry: { recordCounter: () => {}, spendUsd: () => 0, elapsedSec: () => 0 },
  }
}

/** One worker session whose single turn runs `command` as a `bash` tool call; returns its tool result + board. */
async function runWorkerTurn(ws: SwarmWorkspace, command: string) {
  const seen: SwarmLlmRequest['messages'][] = []
  const turns = [reply('run it', command), reply('done')]
  const llm: SwarmLlmPort = {
    model: 'mock',
    calls: () => seen.length,
    spendUsd: () => 0,
    async complete(req) {
      seen.push(req.messages.map(m => ({ ...m })))
      return turns[seen.length - 1] ?? reply('done')
    },
  }
  const board = new SwarmBoard(() => {})
  const r = await runMinimalCodingWorker({
    role: { kind: 'child', mode: 'verify', brief: '' } as const,
    rt: workerRuntime(ws),
    llm,
    board,
    ledger: createSwarmRunLedger(),
    workerId: 'w1',
    area: 'repo:svc',
    target: TARGET,
    sessionId: 's-w1',
    scratchDir: ws.scratchDir,
    workspace: ws,
    signal: new AbortController().signal,
    admitTurn: () => true,
    contextWindow: 64_000,
    toolOutputMaxBytes: 16_384,
    nowMs: () => 0,
  })
  assert.equal(r.stopReason, 'finished')
  const tool = seen[1]!.find(m => m.role === 'tool')?.content ?? ''
  const notes = board
    .readDeltaSince(0)
    .events.filter(e => e.workerId === 'w1')
    .map(e => (e.kind === 'note' ? e.text : e.kind))
  return { tool, notes }
}

test('a worker session binds its host builtins for its lifetime: an in-container script reaches the board', async t => {
  const { ws, counts, shell } = await openSeamWorkspace(t)
  const script = join(dirname(ws.scratchDir), 'in-container.sh')
  // A script file: the host parser never sees the builtin call, only the container shell does.
  writeFileSync(script, 'for t in alpha beta; do kovo-board note "relay $t" || exit 9; done\n')
  const { tool, notes } = await runWorkerTurn(ws, `bash ${script}`)
  assert.match(tool, /^exit=0\n/)
  assert.deepEqual(notes, ['relay alpha', 'relay beta'])
  assert.equal(counts['workspace.relay.dispatcher_bound'], 1)
  assert.equal(counts['workspace.relay.dispatcher_unbound'], 1, 'unbound when the session ended')
  const after = await shell.run('kovo-board note stale')
  assert.equal(after.code, 2, 'the ended session no longer serves the relay')
  await ws.release()
})

test('a compound bash tool call runs in the sandbox bash; its builtins reach the host through the relay', async t => {
  const { ws, counts } = await openSeamWorkspace(t)
  const { tool, notes } = await runWorkerTurn(
    ws,
    'kovo-board note "first (a) -> b" && kovo-board note second; kovo-run --help | head -n 1',
  )
  const [exit, note1, note2, help, ...rest] = tool.trimEnd().split('\n')
  assert.deepEqual([exit, rest], ['exit=0', []], tool)
  assert.match(`${note1}\n${note2}`, /^posted note #1 .*\nposted note #2 /)
  assert.match(help!, /^usage: kovo-run /, 'bash ran the pipe: one help line')
  assert.deepEqual(notes, ['first (a) -> b', 'second'])
  assert.equal(counts['workspace.relay.dispatch.relay_builtin'], 3)
  const lastRun = readFileSync(join(ws.scratchDir, 'last-run.out'), 'utf8')
  assert.ok(lastRun.split('\n').length > 2, 'last-run.out keeps the full kovo-run output')
  await ws.release()
})
