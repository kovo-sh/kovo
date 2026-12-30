import assert from 'node:assert/strict'
import { once } from 'node:events'
import { Agent, createServer, request } from 'node:http'
import { existsSync, mkdtempSync, rmSync } from 'node:fs'
import { connect } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { listenDisposable, spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { fromTest } from './helpers/disposable.ts'
import { checkPerfBudget } from './helpers/perf-budget.ts'

function alive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (error) {
    assert.equal((error as NodeJS.ErrnoException).code, 'ESRCH')
    return false
  }
}

describe('listenDisposable', () => {
  test('keep-alive and upgraded sockets are torn down in <1s', async () => {
    const scope = new RunScope()
    const server = createServer((_req, res) => res.end('ok'))
    server.on('upgrade', (_req, socket) => {
      socket.write(
        'HTTP/1.1 101 Switching Protocols\r\nupgrade: x-test\r\nconnection: upgrade\r\n\r\n',
      )
    })
    const handle = await listenDisposable(scope, server)
    assert.equal(handle.server.keepAliveTimeout, 0)

    const agent = new Agent({ keepAlive: true })
    const body = await new Promise<string>((resolve, reject) => {
      request(`${handle.origin}/`, { agent }, res => {
        let text = ''
        res.on('data', c => (text += String(c)))
        res.on('end', () => resolve(text))
      })
        .on('error', reject)
        .end()
    })
    assert.equal(body, 'ok')

    const raw = connect(handle.port, '127.0.0.1')
    await once(raw, 'connect')
    raw.write(`GET / HTTP/1.1\r\nhost: x\r\nupgrade: x-test\r\nconnection: upgrade\r\n\r\n`)
    const [head] = (await once(raw, 'data')) as [Buffer]
    assert.match(String(head), /^HTTP\/1\.1 101/)
    const rawClosed = once(raw, 'close')

    const started = Date.now()
    await scope.dispose()
    checkPerfBudget({
      file: import.meta.filename,
      name: 'scope-dispose',
      ms: Date.now() - started,
      budgetMs: 1_000,
    })
    assert.equal(handle.server.listening, false)
    await rawClosed
    await handle.close() // idempotent after scope teardown
    agent.destroy()
  })

  test('Unix-socket listener tears down open raw sockets and unlinks the path', async t => {
    const dir = mkdtempSync(join(tmpdir(), 'kovo-disposable-unix-'))
    t.after(() => rmSync(dir, { recursive: true, force: true }))
    const socketPath = join(dir, 'listener.sock')
    const scope = new RunScope()
    const handle = await listenDisposable(scope, (_req, res) => res.end('ok'), { socketPath })
    assert.equal(handle.socketPath, socketPath)
    assert.equal(handle.server.keepAliveTimeout, 0)
    assert.ok(existsSync(socketPath))

    const raw = connect(socketPath)
    await once(raw, 'connect')
    raw.write('GET / HTTP/1.1\r\nhost: x\r\n\r\n')
    const [head] = (await once(raw, 'data')) as [Buffer]
    assert.match(String(head), /^HTTP\/1\.1 200/)
    const rawClosed = once(raw, 'close')

    await scope.dispose()
    await rawClosed
    assert.equal(handle.server.listening, false)
    assert.equal(existsSync(socketPath), false)
    await handle.close()
  })
})

describe('spawnDisposable', { timeout: 4_000 }, () => {
  for (const platform of ['darwin', 'linux'] as const)
    test(`a refused group signal on ${platform} ${platform === 'darwin' ? 'means the group is gone' : 'is an error'}`, async t => {
      const { child, killGroup } = spawnDisposable(fromTest(t), 'sleep', ['60'], {
        stdio: 'ignore',
      })
      await once(child, 'spawn')
      const refused = Object.assign(new Error('kill EPERM'), { code: 'EPERM' })
      const kill = t.mock.method(process, 'kill', () => {
        throw refused
      })
      const real = Object.getOwnPropertyDescriptor(process, 'platform')!
      Object.defineProperty(process, 'platform', { ...real, value: platform })
      try {
        if (platform === 'darwin') await killGroup()
        else await assert.rejects(killGroup(), refused)
      } finally {
        Object.defineProperty(process, 'platform', real)
        kill.mock.restore()
      }
      const exited = once(child, 'exit')
      process.kill(-child.pid!, 'SIGKILL')
      await exited
    })

  const PARENT = `
    const { spawn } = require('node:child_process')
    const g = "process.on('SIGTERM', () => {}); process.stdout.write(String(process.pid)); setInterval(() => {}, 1000)"
    spawn(process.execPath, ['-e', g], { stdio: ['ignore', 'inherit', 'ignore'] })
    setInterval(() => {}, 1000)
  `

  async function grandchildPid(stdout: NodeJS.ReadableStream): Promise<number> {
    const [chunk] = (await once(stdout, 'data')) as [Buffer]
    return Number(String(chunk).trim())
  }

  test('process-group kill reaps a SIGTERM-ignoring grandchild', async () => {
    const scope = new RunScope()
    const { child } = spawnDisposable(scope, process.execPath, ['-e', PARENT], {
      stdio: ['ignore', 'pipe', 'ignore'],
      graceMs: 300,
    })
    const pid = await grandchildPid(child.stdout!)
    assert.ok(alive(pid))
    const started = Date.now()
    await scope.dispose()
    assert.ok(
      Date.now() - started >= 250,
      'SIGTERM-ignoring grandchild needed the SIGKILL escalation',
    )
    assert.equal(alive(pid), false)
    assert.equal(alive(child.pid!), false)
  })

  test('fromTest(t) registers the group kill on t.after', async t => {
    let teardown: (() => void | Promise<void>) | undefined
    const host = fromTest({ after: fn => void (teardown = fn as () => Promise<void>) })
    const { child, killGroup } = spawnDisposable(host, process.execPath, ['-e', PARENT], {
      stdio: ['ignore', 'pipe', 'ignore'],
      graceMs: 300,
    })
    t.after(() => killGroup('SIGKILL'))
    const pid = await grandchildPid(child.stdout!)
    assert.ok(teardown)
    await teardown()
    assert.equal(alive(pid), false)
    await killGroup() // idempotent once the group is gone
  })
})

describe('RunScope timers', () => {
  test('interval and timeout are unref’d and cleared at dispose', async () => {
    const scope = new RunScope()
    let ticks = 0
    let fired = false
    const interval = scope.interval(() => void (ticks += 1), 5)
    const timeout = scope.timeout(() => void (fired = true), 60_000)
    assert.equal(interval.hasRef(), false)
    assert.equal(timeout.hasRef(), false)
    await delay(40)
    assert.ok(ticks > 0)
    await scope.dispose()
    const frozen = ticks
    await delay(30)
    assert.equal(ticks, frozen)
    assert.equal(fired, false)
    assert.throws(() => scope.interval(() => {}, 5), /scope was disposed/)
  })
})
