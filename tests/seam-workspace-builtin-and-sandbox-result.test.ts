/**
 * Seam workspace producers (c86 W0-S3b): every sandbox shell the seam hands the swarm (the run port and each sticky
 * workspace shell) returns the worker's `RuntimeSandboxExecOutcome` losslessly (inline streams XOR a spill pointer),
 * through the coverage observer too, and a broken session is surfaced, never cached. The relay's trust boundary
 * (`isCodingSwarmHostBuiltin`) refuses a frame naming anything but a served host builtin before the bound
 * dispatcher ever runs. Loopback only: a fake shell session and real AF_UNIX relay frames.
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, readFileSync, realpathSync, rmSync, symlinkSync } from 'node:fs'
import { request } from 'node:http'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type {
  RuntimeSandboxExecOutcome,
  RuntimeSandboxExecRequest,
} from '../src/server/core/ports/kovo-scan-runtime.ts'
import {
  RELAY_DIRNAME,
  RELAY_SOCKET_NAME,
} from '../src/server/engine/coding-swarm/builtin-sandbox-relay.ts'
import { seamWorkspaceFields } from '../src/server/engine/coding-swarm/seam-runtime-assembly.ts'
import { createSeamSandbox } from '../src/server/engine/coding-swarm/seam-workspace.ts'
import type { CodingSwarmToolHandlers } from '../src/server/engine/coding-swarm/tool-surface.ts'
import { resolveRunScratchRoot } from '../src/server/runtime/sandbox/worker-backend-mounts.ts'
import { inlineSandboxExecResult, spilledSandboxExecResult } from './helpers/sandbox-exec-result.ts'

type Shell = (req: RuntimeSandboxExecRequest) => Promise<RuntimeSandboxExecOutcome>

async function openSeam(t: TestContext, shell: Shell) {
  const base = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-s3b-')))
  t.after(() => rmSync(base, { recursive: true, force: true }))
  const counts: Record<string, number> = {}
  const bump = (name: string, delta = 1) => void (counts[name] = (counts[name] ?? 0) + delta)
  const releases: boolean[] = []
  const session = { shellExec: (req: RuntimeSandboxExecRequest) => shell(req) }
  const sandbox = createSeamSandbox({
    pool: {
      acquire: async () =>
        ({
          session,
          release: async (broken?: boolean) => void releases.push(broken === true),
        }) as never,
    },
    bump,
    seedSharedPlane: () => undefined,
    runScratchDir: resolveRunScratchRoot(join(base, 'data'), 'run_s3b_0001', {}),
  })
  t.after(() => sandbox.dispose())
  // The engine-facing copy: every shell result passes through the coverage observer's wrapper.
  const fields = seamWorkspaceFields(
    { kind: 'docker_pool', sandbox },
    { observeSandbox: f => ({ ...f }) },
  )
  const ws = await fields.openWorkspace!('w1', new AbortController().signal)
  return { base, sandbox, ws, counts, releases }
}

test('workspace + run shells return the exec result ADT losslessly (inline XOR spilled)', async t => {
  const spilled = spilledSandboxExecResult({
    outputPath: '/kovo-scratch/.spill/out-1.txt',
    totalBytes: 9_000_000,
    head: 'HEAD',
    tail: 'TAIL',
    spillTruncated: true,
    exitCode: 3,
  })
  const inline = inlineSandboxExecResult({ stdout: 'out', stderr: 'err' })
  const queue = [spilled, inline, spilled]
  // The release-time scratch flush runs one more (inline) shell call.
  const { sandbox, ws, counts } = await openSeam(t, async () => queue.shift() ?? inline)

  const a: RuntimeSandboxExecOutcome = await ws.sandbox.execBash({ command: 'big' })
  assert.deepEqual(a, spilled)
  assert.equal(a.truncated && a.outputPath, '/kovo-scratch/.spill/out-1.txt')
  const b = await ws.sandbox.execBash({ command: 'small' })
  assert.deepEqual(b, inline)
  assert.equal(b.truncated ? 'spilled' : `${b.stdout}|${b.stderr}`, 'out|err')
  const c: RuntimeSandboxExecOutcome = await sandbox.port.execBash({ command: 'run-port' })
  assert.deepEqual(c, spilled)

  assert.equal(counts['sandbox.shell_exec.spilled'], 2)
  assert.equal(counts['sandbox.shell_exec.spill_truncated'], 2)
  assert.equal(counts['sandbox.shell_exec.calls'], 3)
  await ws.release()
})

test('a session that throws surfaces its error, is released broken and never cached', async t => {
  const boom = new Error('session died')
  let fail = true
  const { sandbox, ws, counts, releases } = await openSeam(t, async () => {
    if (fail) throw boom
    return inlineSandboxExecResult({ stdout: 'ok' })
  })
  await assert.rejects(sandbox.port.execBash({ command: 'x' }), err => err === boom)
  assert.deepEqual(releases, [true])
  await assert.rejects(ws.sandbox.execBash({ command: 'x' }), err => err === boom)
  assert.deepEqual(releases, [true, true], 'the broken sticky lease is dropped')
  fail = false
  const next = await ws.sandbox.execBash({ command: 'x' })
  assert.equal(next.truncated ? '' : next.stdout, 'ok')
  assert.equal(counts['workspace.container_opened'], 2, 'the next command reopens the container')
  await ws.release()
})

function postFrame(
  socketPath: string,
  frame: unknown,
): Promise<{ exitCode: number; text: string }> {
  return new Promise((resolve, reject) => {
    const req = request({ socketPath, path: '/relay', method: 'POST' }, res => {
      let body = ''
      res.on('data', (b: Buffer) => void (body += b.toString()))
      res.on('end', () => resolve(JSON.parse(body) as { exitCode: number; text: string }))
    })
    req.on('error', reject)
    req.end(JSON.stringify(frame))
  })
}

test('relay trust boundary: a frame naming no served host builtin never reaches the bound dispatcher', async t => {
  const { base, ws, counts } = await openSeam(t, async () => inlineSandboxExecResult())
  await ws.sandbox.execBash({ command: 'true' }) // opens the lease: relay socket + capability token
  const mount = join(base, 'm') // short alias: the deep run scratch socket path must fit `sun_path`
  symlinkSync(ws.scratchDir, mount)
  const socketPath = join(mount, RELAY_SOCKET_NAME)
  const token = readFileSync(join(ws.scratchDir, RELAY_DIRNAME, 'token'), 'utf8').trim()

  const served: string[] = []
  const handlers: CodingSwarmToolHandlers = {
    kovoRun: async argv => {
      served.push(`kovo-run ${argv.join(' ')}`)
      return { exitCode: 0, text: 'ran' }
    },
    kovoBoard: argv => {
      served.push(`kovo-board ${argv.join(' ')}`)
      return { exitCode: 0, text: 'noted' }
    },
    shell: async () => assert.fail('the relay never reaches the shell handler'),
    counter: () => undefined,
  }
  const unbind = ws.bindBuiltinRelayDispatcher(handlers)
  for (const builtin of ['kovo-http', 'kovo-prove', 'bash', 'KOVO-RUN', 'kovo-run ', '']) {
    const r = await postFrame(socketPath, { v: 1, token, builtin, argv: ['x'] })
    assert.equal(r.exitCode, 2, builtin)
    assert.match(r.text, /malformed request: request names no host builtin/, builtin)
  }
  assert.deepEqual(served, [], 'no refused frame was dispatched')
  assert.equal(counts['workspace.relay.dispatch.usage_refused'], 6)

  const ok = await postFrame(socketPath, {
    v: 1,
    token,
    builtin: 'kovo-board',
    argv: ['note', 'hi'],
  })
  assert.deepEqual(ok, { exitCode: 0, text: 'noted' })
  assert.deepEqual(served, ['kovo-board note hi'])
  assert.equal(counts['workspace.relay.dispatch.relay_builtin'], 1)
  unbind()
  await ws.release()
})
