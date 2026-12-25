/**
 * Zero-`docker exec` worker backend (docker compose `docker-proxy` with `EXEC: "0"`).
 *
 * `tecnativa/docker-socket-proxy` with `EXEC: "0"` answers every exec API call with HTTP 403. The
 * docker CLI stub below fails ANY command containing `exec` the same way, and every "container" is
 * the REAL `worker/bridge.ts --session` process attached over stdio (exactly what
 * `docker container start --attach --interactive` provides), so these tests prove end to end:
 *   1. a >48 KiB `--session` `shell_exec` response (JSON-escaped control bytes) spills to the host-mounted
 *      `/kovo-ipc` dir and is hydrated with size + SHA-256 verification (then unlinked); tampered and symlinked
 *      pointers fail closed;
 *   2. a spilled pointer without a mounted host IPC dir is refused with a typed error.
 */
import assert from 'node:assert/strict'
import { spawn, type ChildProcess } from 'node:child_process'
import { createHash, randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { existsSync, mkdtempSync, readdirSync, rmSync, symlinkSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'
import { LinuxWorkerBackend, type DockerRunner } from '../src/server/runtime/sandbox/worker-backend.ts'
import { readMountedIpcRef } from '../src/server/runtime/sandbox/worker-ipc.ts'

const BRIDGE = join(import.meta.dirname, '..', 'worker', 'bridge.ts')

function tempDir(t: { after(fn: () => void): void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function mountSource(args: string[], target: string): string | undefined {
  const flag = args.find(arg => arg.startsWith('type=bind,') && arg.includes(`,target=${target}`))
  return flag ? /^type=bind,source=([^,]+),/.exec(flag)?.[1] : undefined
}

/** Docker CLI stub behind an `EXEC: "0"` socket proxy: any exec is a 403, everything else is recorded. */
function execForbiddenDocker() {
  const calls: string[][] = []
  const createArgs = new Map<string, string[]>()
  const states = new Map<string, string>()
  const procs = new Map<string, ChildProcess>()
  const runner: DockerRunner = async args => {
    calls.push([...args])
    if (args.includes('exec')) throw new Error('Error response from daemon: 403 Forbidden (EXEC=0)')
    const verb = args[0] === 'container' ? args[1] : args[0]
    const name = args[args.length - 1]!
    if (verb === 'create') {
      const created = args[args.indexOf('--name') + 1]!
      createArgs.set(created, [...args])
      states.set(created, 'created')
    } else if (verb === 'inspect') {
      return `${states.get(name) ?? 'missing'}\n`
    } else if (verb === 'stop' || verb === 'rm') {
      const target = verb === 'rm' ? args.slice(2).filter(a => !a.startsWith('-')).at(-1)! : name
      procs.get(target)?.kill('SIGKILL')
      if (verb === 'rm') states.delete(target)
      else states.set(target, 'exited')
    } else if (verb === 'image') {
      return 'sha256:test\n'
    }
    return ''
  }
  return { runner, calls, createArgs, states, procs, execCalls: () => calls.filter(args => args.includes('exec')) }
}

/** `container start --attach --interactive <name>` = the real bridge, with `/kovo-ipc` bound to the host dir. */
function realBridgeSpawner(docker: ReturnType<typeof execForbiddenDocker>, extraEnv: NodeJS.ProcessEnv = {}) {
  const attached: string[] = []
  const spawner = (name: string): ChildProcess => {
    attached.push(name)
    const ipcDir = mountSource(docker.createArgs.get(name) ?? [], '/kovo-ipc')
    assert.ok(ipcDir, `container ${name} must mount a host /kovo-ipc dir`)
    const child = spawn(process.execPath, [BRIDGE, '--session'], {
      env: { PATH: process.env.PATH, KOVO_IPC_DIR: ipcDir, ...extraEnv },
      stdio: ['pipe', 'pipe', 'pipe'],
    })
    docker.procs.set(name, child)
    docker.states.set(name, 'running')
    child.once('exit', () => { if (docker.states.get(name) === 'running') docker.states.set(name, 'exited') })
    // Emulate the bind mount: inside the container the spill dir IS `/kovo-ipc`.
    const stdout = new PassThrough()
    let pending = ''
    child.stdout!.on('data', (chunk: Buffer) => {
      pending += chunk.toString('utf8')
      const cut = pending.lastIndexOf('\n') + 1
      if (cut > 0) { stdout.write(pending.slice(0, cut).replaceAll(`"path":"${ipcDir}/`, '"path":"/kovo-ipc/')); pending = pending.slice(cut) }
    })
    const attachedCli = Object.assign(new EventEmitter(), { stdin: child.stdin, stdout, stderr: child.stderr, kill: (sig?: NodeJS.Signals) => child.kill(sig) })
    child.stdout!.once('end', () => stdout.end())
    child.once('close', (code, sig) => setImmediate(() => attachedCli.emit('close', code, sig)))
    child.once('error', err => attachedCli.emit('error', err))
    return attachedCli as unknown as ChildProcess
  }
  return { spawner, attached }
}

function fakeAttachedBridge(onLine: (msg: Record<string, unknown>, reply: (payload: Record<string, unknown>) => void) => void) {
  return (_name: string): ChildProcess => {
    const emitter = new EventEmitter() as ChildProcess
    const stdin = new PassThrough()
    const stdout = new PassThrough()
    Object.assign(emitter, { stdin, stdout, stderr: new PassThrough(), kill: () => { emitter.emit('close', 0, null); return true } })
    let buf = ''
    stdin.on('data', (chunk: Buffer) => {
      buf += chunk.toString('utf8')
      for (let nl = buf.indexOf('\n'); nl !== -1; nl = buf.indexOf('\n')) {
        const line = buf.slice(0, nl).trim()
        buf = buf.slice(nl + 1)
        if (line) onLine(JSON.parse(line) as Record<string, unknown>, payload => stdout.write(JSON.stringify(payload) + '\n'))
      }
    })
    return emitter
  }
}

describe('worker backend under an EXEC=0 docker socket proxy (zero docker exec)', () => {
  test('a >48 KiB --session response spills to the host /kovo-ipc mount and is SHA-256 verified', async t => {
    const docker = execForbiddenDocker()
    const { spawner, attached } = realBridgeSpawner(docker, { KOVO_SCRATCH: tempDir(t, 'kovo-zx-scratch-') })
    const backend = new LinuxWorkerBackend({ dockerRunner: docker.runner, sessionSpawner: spawner })
    t.after(() => backend.closeWarmPool())

    const session = await backend.openSession('asgn-spill', AbortSignal.timeout(20_000))
    assert.equal(attached.length, 1)
    const ipcDir = mountSource(docker.createArgs.get(attached[0]!)!, '/kovo-ipc')!
    assert.ok(docker.createArgs.get(attached[0]!)!.includes('KOVO_IPC_DIR=/kovo-ipc'))

    // 30 000 inline bytes of \x01 JSON-escape to `\u0001` (6 bytes each): a ~180 KB NDJSON reply must spill.
    const big = '\x01'.repeat(30_000)
    assert.ok(Buffer.byteLength(JSON.stringify(big)) > 64 * 1024)
    const result = await session.shellExec!(
      { command: "head -c 30000 /dev/zero | tr '\\0' '\\1'", maxInlineBytes: 32_768 },
      AbortSignal.timeout(20_000),
    )
    assert.equal(result.exitCode, 0)
    assert.equal(result.truncated, false)
    assert.equal(result.stdout, big, 'spilled payload hydrated intact through /kovo-ipc')
    assert.deepEqual(readdirSync(ipcDir), [], 'the spilled file is unlinked after it is read')

    await session.close()
    assert.equal(existsSync(ipcDir), false, 'the cold session host /kovo-ipc dir is removed with the container')
    assert.deepEqual(docker.execCalls(), [], 'zero docker exec calls')
  })

  test('tampered and symlinked /kovo-ipc pointers fail closed and end the session', async t => {
    const docker = execForbiddenDocker()
    const secret = tempDir(t, 'kovo-host-secret-')
    const secretFile = join(secret, 'host.json')
    const secretText = JSON.stringify({ ok: true, result: { exitCode: 0, stdout: 'host-only', stderr: '', outputs: {}, timedOut: false } })
    writeFileSync(secretFile, secretText)
    let mode: 'tamper' | 'symlink' = 'tamper'
    let ipcDir = ''
    const spawner = (name: string) => {
      ipcDir = mountSource(docker.createArgs.get(name)!, '/kovo-ipc')!
      return fakeAttachedBridge((msg, reply) => {
        if (msg.op === 'shutdown') return reply({ id: msg.id, ok: true })
        const file = `${randomUUID()}.json`
        if (mode === 'symlink') {
          symlinkSync(secretFile, join(ipcDir, file))
          return reply({ id: msg.id, ok: true, resultRef: { path: `/kovo-ipc/${file}`, bytes: Buffer.byteLength(secretText), sha256: createHash('sha256').update(secretText).digest('hex') } })
        }
        const text = JSON.stringify({ id: msg.id, ok: true, result: { exitCode: 0, stdout: 'x', stderr: '', outputs: {}, timedOut: false } })
        writeFileSync(join(ipcDir, file), text)
        reply({ id: msg.id, ok: true, resultRef: { path: `/kovo-ipc/${file}`, bytes: Buffer.byteLength(text), sha256: '0'.repeat(64) } })
      })(name)
    }
    const backend = new LinuxWorkerBackend({ dockerRunner: docker.runner, sessionSpawner: spawner })
    t.after(() => backend.closeWarmPool())

    const s1 = await backend.openSession('asgn-tamper', AbortSignal.timeout(5_000))
    await assert.rejects(s1.shellExec!({ command: 'true' }, AbortSignal.timeout(5_000)), /checksum mismatch/)
    await s1.close()

    mode = 'symlink'
    const s2 = await backend.openSession('asgn-symlink', AbortSignal.timeout(5_000))
    await assert.rejects(s2.shellExec!({ command: 'true' }, AbortSignal.timeout(5_000)), /ELOOP|not a regular file/)
    await s2.close()
    assert.equal(existsSync(secretFile), true, 'a symlinked pointer never touches the host target')
    assert.deepEqual(docker.execCalls(), [], 'zero docker exec calls')
  })

  test('readMountedIpcRef enforces the mount, path, size and SHA-256 invariants', t => {
    const dir = tempDir(t, 'kovo-ipc-unit-')
    const text = JSON.stringify({ ok: true, payload: 'p'.repeat(70_000) })
    const sha256 = createHash('sha256').update(text).digest('hex')
    const name = `${randomUUID()}.json`
    writeFileSync(join(dir, name), text)
    assert.equal((readMountedIpcRef(dir, { path: `/kovo-ipc/${name}`, bytes: Buffer.byteLength(text), sha256 }) as { payload: string }).payload.length, 70_000)
    assert.equal(existsSync(join(dir, name)), false, 'unlinked after read')
    assert.throws(() => readMountedIpcRef(dir, { path: '/kovo-ipc/../etc/passwd', bytes: 1, sha256 }))
    assert.throws(() => readMountedIpcRef(dir, { path: `/tmp/kovo-ipc/${name}`, bytes: 1, sha256 }))
    writeFileSync(join(dir, name), text)
    assert.throws(() => readMountedIpcRef(dir, { path: `/kovo-ipc/${name}`, bytes: Buffer.byteLength(text) - 1, sha256 }), /size mismatch/)

    // No mounted host dir (the session already released it): refused, never read from anywhere else.
    assert.throws(
      () => readMountedIpcRef(undefined, { path: `/kovo-ipc/${name}`, bytes: Buffer.byteLength(text), sha256 }),
      { code: 'WORKER_IPC_MOUNT_MISSING' },
    )
  })
})
