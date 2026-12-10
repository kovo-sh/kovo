/**
 * `/kovo-ptc` host mount lifecycle on `LinuxWorkerBackend` & `WarmWorkerPool`.
 *
 * The Programmatic Tool Calling runtime (client SDK, bridge `op: 'ptc'` runner, `session.ptcExec`) is retired; this
 * pins only the surviving readonly mount plumbing until the mount itself is removed: cold-session allocation and
 * cleanup, Layer-3 `rpcMountDir` exclusion, and warm-pool reuse preservation.
 */
import assert from 'node:assert/strict'
import { type ChildProcess } from 'node:child_process'
import { randomUUID } from 'node:crypto'
import { EventEmitter } from 'node:events'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { PassThrough } from 'node:stream'
import { describe, test } from 'node:test'
import { PTC_CONTAINER_DIR } from '../src/server/runtime/tools/ptc-rpc.ts'
import { LinuxWorkerBackend, type DockerRunner } from '../src/server/runtime/sandbox/worker-backend.ts'

function makeTempDir(t: { after(fn: () => void | Promise<void>): void }, prefix = 'kovo-ptc-test-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

function extractMounts(args: string[]): string[] {
  const mounts: string[] = []
  for (let i = 0; i < args.length; i += 1) {
    if (args[i] === '--mount' && args[i + 1]) mounts.push(args[i + 1]!)
  }
  return mounts
}

function makeFakeSessionSpawner(onRequest: (msg: Record<string, unknown>) => Record<string, unknown>) {
  const children: Array<{ proc: ChildProcess; emitClose: (code: number) => void }> = []
  const spawner = (_name: string): ChildProcess => {
    const emitter = new EventEmitter() as ChildProcess
    const stdin = new PassThrough()
    const stdout = new PassThrough()
    const stderr = new PassThrough()
    ;(emitter as unknown as { stdin: PassThrough; stdout: PassThrough; stderr: PassThrough }).stdin = stdin
    ;(emitter as unknown as { stdout: PassThrough }).stdout = stdout
    ;(emitter as unknown as { stderr: PassThrough }).stderr = stderr
    let buf = ''
    let closed = false
    const emitClose = (code: number) => {
      if (closed) return
      closed = true
      emitter.emit('close', code, null)
    }
    ;(emitter as unknown as { kill: () => boolean }).kill = () => {
      emitClose(0)
      return true
    }
    stdin.on('data', (chunk: Buffer) => {
      buf += chunk.toString('utf8')
      let nl = buf.indexOf('\n')
      while (nl !== -1) {
        const line = buf.slice(0, nl).trim()
        buf = buf.slice(nl + 1)
        if (line) {
          const msg = JSON.parse(line) as Record<string, unknown>
          if (msg.op === 'shutdown') {
            stdout.write(JSON.stringify({ id: msg.id, ok: true }) + '\n')
            emitClose(0)
          } else {
            const reply = onRequest(msg)
            stdout.write(JSON.stringify({ id: msg.id, ok: true, result: reply }) + '\n')
          }
        }
        nl = buf.indexOf('\n')
      }
    })
    children.push({ proc: emitter, emitClose })
    return emitter
  }
  return { spawner, children }
}

describe('LinuxWorkerBackend /kovo-ptc mount lifecycle', () => {
  test('cold session mounts /kovo-ptc readonly and cleans it up; Layer-3 rpcMountDir omits /kovo-ptc', async t => {
    const createCalls: string[][] = []
    const dockerRunner: DockerRunner = async args => {
      if (args[0] === 'container' && args[1] === 'create') {
        createCalls.push(args)
        return 'created'
      }
      return ''
    }
    const { spawner } = makeFakeSessionSpawner(() => ({}))
    const backend = new LinuxWorkerBackend({ dockerRunner, sessionSpawner: spawner })
    const session = await backend.openSession(randomUUID(), AbortSignal.timeout(5_000))
    assert.ok(session.ptcHostDir, 'cold session must expose ptcHostDir')
    assert.equal(existsSync(session.ptcHostDir), true)
    const ptcHostDir = session.ptcHostDir
    const mounts = extractMounts(createCalls[0]!)
    assert.equal(mounts.some(m => m.includes(`target=${PTC_CONTAINER_DIR},readonly`)), true)
    assert.equal('ptcExec' in session, false, 'the retired PTC exec op is not on the session surface')

    await session.close()
    assert.equal(existsSync(ptcHostDir), false, 'cold session ptcHostDir must be removed when container closes')

    // Layer-3 verify container (rpcMountDir set) must NOT mount /kovo-ptc.
    const rpcDir = makeTempDir(t, 'kovo-rpc-only-')
    const verifySession = await backend.openSession(randomUUID(), AbortSignal.timeout(5_000), { rpcMountDir: rpcDir })
    assert.equal(verifySession.ptcHostDir, undefined)
    const verifyMounts = extractMounts(createCalls[1]!)
    assert.equal(verifyMounts.some(m => m.includes(`target=${PTC_CONTAINER_DIR}`)), false)
    await verifySession.close()
  })

  test('warm-pool container preserves /kovo-ptc hostDir across reuse and removes it on pool close', async () => {
    const createCalls: string[][] = []
    const dockerRunner: DockerRunner = async args => {
      if (args[0] === 'container' && args[1] === 'create') {
        createCalls.push(args)
        return 'created'
      }
      if (args[0] === 'container' && args[1] === 'inspect') {
        return args.includes('{{.State.Status}}') ? 'exited' : 'exited\t<no value>'
      }
      return ''
    }
    const { spawner } = makeFakeSessionSpawner(() => ({
      ok: true,
      result: null,
      stdout: '',
      stderr: '',
      exitCode: 0,
      durationMs: 5,
    }))
    const backend = new LinuxWorkerBackend({
      runId: 'run-ptc-warm',
      cell: `ptc-warm-${randomUUID().slice(0, 8)}`,
      dockerRunner,
      sessionSpawner: spawner,
    })
    backend.setWarmPoolPolicy('run-ptc-warm:v1')

    const s1 = await backend.openSession(randomUUID(), AbortSignal.timeout(5_000), { warmPoolPolicy: 'run-ptc-warm:v1' })
    assert.ok(s1.ptcHostDir)
    const warmDir = s1.ptcHostDir
    assert.equal(existsSync(warmDir), true)
    assert.equal(extractMounts(createCalls[0]!).some(m => m.includes(`target=${PTC_CONTAINER_DIR},readonly`)), true)
    await s1.close()

    // Warm container returned to idle pool: ptcHostDir MUST remain intact for reuse!
    assert.equal(existsSync(warmDir), true, 'warm container ptcHostDir must survive release into pool')

    const s2 = await backend.openSession(randomUUID(), AbortSignal.timeout(5_000), { warmPoolPolicy: 'run-ptc-warm:v1' })
    assert.equal(s2.ptcHostDir, warmDir, 'reused warm container must keep the same ptcHostDir')
    assert.equal(createCalls.length, 1, 'second session must reuse the warm container without cold create')
    await s2.close()

    await backend.closeWarmPool()
    assert.equal(existsSync(warmDir), false, 'closing the warm pool must clean up container ptcHostDir')
  })
})
