/**
 * P34 Fix 1B (`<5s`, `$0`, zero LLM): the time a relayed `kovo-run` spends host-side is not billed to its sandbox
 * shell's timeout. Real seams: the builtin relay + its `bash` shim under the worker's own `shell_exec` runner.
 */
import assert from 'node:assert/strict'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { describe, it, type TestContext } from 'node:test'
import { MAX_SHELL_HOST_WAIT_MS } from '../src/server/core/budgets/run-safety-budgets-shell.ts'
import { openBuiltinSandboxRelay } from '../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import {
  shellHostWaitMsOf,
  shellTimeoutMsOf,
} from '../src/server/engine/coding-swarm/tool-surface.ts'
import { UNRECORDED_TURN0 } from '../src/server/observability/turn0-timeline.ts'
import {
  shellExecRequestSchema,
  type ShellExecRequest,
} from '../src/server/runtime/sandbox/worker-backend.ts'
import { createShellExecRunner } from '../worker/shell-exec.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

/**
 * The clock of the shell timeout, moved only by `pass`: on a busy machine the start of `kovo-run` alone can take longer
 * than the timeout, and that says nothing about who is billed for the time spent host-side.
 */
function shellClock(t: TestContext) {
  const STEP_MS = 100
  let now = 0
  t.mock.method(performance, 'now', () => now)
  t.mock.timers.enable({ apis: ['setInterval'] })
  return {
    pass: (ms: number) => {
      for (const end = now + ms; now < end; ) {
        now += STEP_MS
        t.mock.timers.tick(STEP_MS)
      }
    },
  }
}

/** The relay + the worker's real `shell_exec` runner on one scratch; every `kovo-run` takes `servedMs` host-side. */
async function relayedShell(t: TestContext, servedMs: number) {
  const clock = shellClock(t)
  const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-p34-'))
  t.after(() => rmSync(scratchDir, { recursive: true, force: true }))
  const relay = await openBuiltinSandboxRelay({
    scratchDir,
    mountedAt: scratchDir,
    dispatch: async () => {
      clock.pass(servedMs)
      return { outcome: 'relay_builtin', exitCode: 0, text: 'served' }
    },
    bump: () => {},
  })
  t.after(() => relay.close())
  relay.rotateToken()
  const run = createShellExecRunner({ scratchDir })
  const env = { PATH: `${relay.shellPath}:${dirname(process.execPath)}` }
  const exec = (command: string, maxMs: number) =>
    run({ command, env, timeoutMs: 1_000, hostWait: { markerPath: relay.waitMarkerPath, maxMs } })
  return { relay, exec, clock }
}

describe('P34: host-served time is not billed to the shell timeout', () => {
  it('a relayed kovo-run outlasting the shell timeout completes, and its marker is gone', async t => {
    const { relay, exec } = await relayedShell(t, 1_300)
    const res = await exec(`kovo-run -e 'x' | cat`, 60_000)
    assert.equal(res.exitCode, 0, JSON.stringify(res))
    assert.equal(res.stdout, 'served\n')
    assert.equal(existsSync(relay.waitMarkerPath), false)
  })

  it("the shell's own time stays bounded, and so does the unbilled wait", async t => {
    const { exec, clock } = await relayedShell(t, 2_000)
    const sleeping = exec('sleep 30', 60_000)
    clock.pass(1_000)
    const own = await sleeping
    assert.equal(own.exitCode, 124)
    const waited = await exec(`kovo-run -e 'x' | cat`, 200)
    assert.equal(waited.exitCode, 124)
  })

  it('the wait is capped by the run deadline; only a relayed kovo-run gets one', () => {
    const now = 1_000_000
    const waitOf = (deadlineMs: number | undefined) => {
      const timeoutMs = shellTimeoutMsOf('relayed_kovo_run', deadlineMs, now)
      return shellHostWaitMsOf('relayed_kovo_run', timeoutMs, deadlineMs, now)
    }
    assert.equal(waitOf(now + 600_000), 480_000)
    assert.equal(waitOf(now + 70_000), 0)
    assert.equal(waitOf(undefined), MAX_SHELL_HOST_WAIT_MS)
    assert.equal(shellHostWaitMsOf('default', 60_000, undefined, now), 0)
  })

  it('the workspace shell carries the wait to the worker, and a run abort still cancels it at once', async t => {
    const requests: ShellExecRequest[] = []
    const run = new AbortController()
    const session = {
      shellExec: (req: ShellExecRequest, signal: AbortSignal) => {
        requests.push(shellExecRequestSchema.parse(req))
        return new Promise<never>((_, reject) => {
          signal.addEventListener('abort', () => reject(signal.reason as Error), { once: true })
          setTimeout(() => run.abort(new Error('run aborted')), 20)
        })
      },
    }
    const sandbox = createSeamSandbox({
      timeline: UNRECORDED_TURN0,
      leaseMode: 'sticky_workspace',
      pool: { acquire: async () => ({ session, release: async () => undefined }) as never },
      runSignal: run.signal,
      bump: () => {},
      seedSharedPlane: () => undefined,
    })
    t.after(() => sandbox.dispose())
    const ws = await sandbox.openWorkspace('w1', new AbortController().signal)
    const call = ws.sandbox.execBash({ command: 'kovo-run', timeoutMs: 1_000, hostWaitMs: 60_000 })
    await assert.rejects(call, /run aborted/)
    assert.deepEqual(requests[0]?.hostWait, {
      markerPath: '/kovo-scratch/.kovo-relay/waiting',
      maxMs: 60_000,
    })
  })
})

describe('a Mac refuses to signal a group: the shell asks ps whether a member still runs', () => {
  /** One `shell_exec` in a process that takes the macOS side, where `kill` answers EPERM for every group. */
  const refused = (t: TestContext, command: string) => {
    const scratchDir = mkdtempSync(join(tmpdir(), 'kovo-eperm-'))
    t.after(() => rmSync(scratchDir, { recursive: true, force: true }))
    const src = `
      const { createShellExecRunner } = await import(${JSON.stringify(new URL('../worker/shell-exec.ts', import.meta.url).href)})
      Object.defineProperty(process, 'platform', { value: 'darwin' })
      const kill = process.kill.bind(process)
      const groups = new Set()
      process.kill = (pid, signal) => {
        if (pid > 0) return kill(pid, signal)
        groups.add(pid)
        throw Object.assign(new Error('kill EPERM'), { code: 'EPERM' })
      }
      process.on('exit', () => { for (const group of groups) try { kill(group, 'SIGKILL') } catch {} })
      const run = createShellExecRunner({ scratchDir: ${JSON.stringify(scratchDir)} })
      const { exitCode, stdout } = await run({ command: ${JSON.stringify(command)} })
      console.log(JSON.stringify({ exitCode, stdout }))`
    return spawnAsync(t, process.execPath, ['--input-type=module', '-e', src], {
      cwd: scratchDir,
      signal: t.signal,
    })
  }

  it('no member left: the group is gone and the shell answers', async t => {
    const r = await refused(t, 'echo done')
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(JSON.parse(r.stdout), { exitCode: 0, stdout: 'done\n' })
  })

  it('a live member: the refusal is reported', async t => {
    const r = await refused(t, 'sleep 30 >/dev/null 2>&1 & echo done')
    assert.notEqual(r.status, 0, r.stdout)
    assert.match(r.stderr, /kill EPERM/)
  })
})
