/**
 * Standing consumer idle hang (merge-queue-daemon.mjs --daemon): an awaited child whose stdout a daemonized
 * descendant inherits (an OpenSSH ControlPersist master, a gate's `&` job) never wedges the loop. Before, the
 * consume cycle settled on `'close'`, which waits for EVERY pipe holder: the daemon slept with zero children, no
 * log line, and the queue flock held. Now cycles settle on the child's own exit (exit-settled-spawn.mts), the next
 * cycle runs while the holders are still alive, and a SIGTERM exits as soon as the current cycle ends.
 */
import { test } from 'node:test'
import assert from 'node:assert/strict'
import { spawn } from 'node:child_process'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnExitSettled } from '../scripts/lib/exit-settled-spawn.mts'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (f: string) => pathToFileURL(join(ROOT, 'scripts', 'lib', f)).href

/** A consume-cycle child that leaves a detached stdout holder behind (pid appended to argv[2]), prints, exits. */
const CYCLE_CHILD = `
import { spawn } from 'node:child_process'
import { appendFileSync } from 'node:fs'
const holder = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 20000)'], {
  detached: true,
  stdio: ['ignore', 'inherit', 'ignore'],
})
appendFileSync(process.argv[2], holder.pid + '\\n')
holder.unref()
process.stdout.write('{"cycle":"done"}\\n')
setTimeout(() => {}, 150)
`

/** The real runQueuedDaemon over one queued ticket; every cycle runs CYCLE_CHILD through the real spawnGroup. */
const DRIVER = `
import { join } from 'node:path'
import { runQueuedDaemon, spawnGroup } from ${JSON.stringify(lib('merge-queue-consumer.mts'))}
import { enqueueBranch, queuePath } from ${JSON.stringify(lib('merge-train-queue.mjs'))}
const [state, cycleChild, pids] = process.argv.slice(2)
enqueueBranch({ branch: 'agents/app-a', sha: 'a'.repeat(40) }, { file: queuePath() })
const log = m => process.stderr.write(m + '\\n')
let n = 0
const code = await runQueuedDaemon(
  { repo: state, base: 'main', remoteGate: 'local', push: false, json: false, interval: 0.05, coalesceMs: 0 },
  {
    lockPath: join(state, 'merge-queue.lock'),
    redLock: join(state, 'main-red.lock'),
    standingFile: join(state, 'standing.json'),
    log,
    onRedLock: async () => false,
    runCycle: async o => {
      const k = ++n
      log('CYCLE_START ' + k)
      const r = await spawnGroup(process.execPath, [cycleChild, pids], { cwd: state, abort: o.abortSignal })
      log('CYCLE_END ' + k + ' code=' + r.code + ' out=' + r.output.trim())
      return { code: 0, dequeued: 1, merged: [], results: [], gateCalls: 0, landings: 0,
        queue: { dequeued: 1, settled: { failed: [] } } }
    },
  },
)
log('DAEMON_EXIT ' + code)
process.exitCode = code
`

const alive = (pid: number) => {
  try {
    process.kill(pid, 0)
    return true
  } catch {
    return false
  }
}
const pidsIn = (file: string) =>
  readFileSync(file, 'utf8').split('\n').filter(Boolean).map(Number)

function fixture(t: { after: (fn: () => void) => void }) {
  const dir = mkdtempSync(join(tmpdir(), 'kovo-daemon-idle-hang-'))
  const cycleChild = join(dir, 'cycle-child.mjs')
  const pids = join(dir, 'holders.pids')
  writeFileSync(cycleChild, CYCLE_CHILD)
  writeFileSync(pids, '')
  t.after(() => {
    for (const pid of pidsIn(pids)) if (alive(pid)) process.kill(pid, 'SIGKILL')
    rmSync(dir, { recursive: true, force: true })
  })
  return { dir, cycleChild, pids }
}

test("baseline: a child's 'close' stays pending while a daemonized descendant holds its stdout", async t => {
  const f = fixture(t)
  const child = spawn(process.execPath, [f.cycleChild, f.pids], { stdio: ['ignore', 'pipe', 'inherit'] })
  let closed = false
  child.on('close', () => (closed = true))
  child.stdout.resume()
  await new Promise(r => child.once('exit', r))
  const [holder] = pidsIn(f.pids)
  assert.ok(alive(holder!), 'holder outlives the child')
  assert.equal(closed, false, "'close' cannot fire while the holder keeps the pipe open")
})

test('the daemon loop keeps cycling past stdout holders, and SIGTERM exits after the current cycle', async t => {
  const f = fixture(t)
  const driver = join(f.dir, 'driver.mjs')
  writeFileSync(driver, DRIVER)
  const state = join(f.dir, 'state')
  const env = { ...process.env, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state, KOVO_MERGE_NO_PUSH: '1' }
  const proc = spawn(process.execPath, [driver, state, f.cycleChild, f.pids], {
    cwd: f.dir,
    env,
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  t.after(() => proc.kill('SIGKILL'))
  const lines: string[] = []
  let signalled = false
  let holderAliveAtSecondCycle = false
  proc.stderr.setEncoding('utf8')
  let buf = ''
  proc.stderr.on('data', (c: string) => {
    buf += c
    const parts = buf.split('\n')
    buf = parts.pop()!
    for (const line of parts) {
      lines.push(line)
      if (!signalled && line === 'CYCLE_START 2') {
        // Cycle 1 settled while its stdout holder still runs: a 'close'-settled cycle could not have.
        holderAliveAtSecondCycle = alive(pidsIn(f.pids)[0]!)
        signalled = true
        proc.kill('SIGTERM')
      }
    }
  })
  const [code, signal] = await new Promise<[number | null, string | null]>(r =>
    proc.once('exit', (c, s) => r([c, s])),
  )
  const out = lines.join('\n')
  assert.equal(signal, null, out)
  assert.equal(code, 0, out)
  assert.equal(holderAliveAtSecondCycle, true, out)
  for (const pid of pidsIn(f.pids)) assert.ok(alive(pid), `holder ${pid} still alive at exit`)
  const sigAt = lines.findIndex(l => l.includes('SIGTERM — finishing the current cycle'))
  assert.ok(sigAt >= 0, out)
  const starts = lines.filter(l => l.startsWith('CYCLE_START ')).map(l => l.slice('CYCLE_START '.length))
  const ends = lines.filter(l => l.startsWith('CYCLE_END ')).map(l => l.split(' ')[1])
  assert.deepEqual(ends, starts, `every started cycle finished:\n${out}`)
  assert.ok(lines.filter(l => l.startsWith('CYCLE_END ')).every(l => l.endsWith('code=0 out={"cycle":"done"}')), out)
  assert.ok(!lines.slice(sigAt).some(l => l.startsWith('CYCLE_START ')), `no cycle starts after SIGTERM:\n${out}`)
  assert.ok(lines.includes('daemon stopped'), out)
  assert.equal(lines.at(-1), 'DAEMON_EXIT 0', out)
})

test('spawnExitSettled settles a never-started child as spawn_error', async t => {
  const f = fixture(t)
  const { settled } = spawnExitSettled(join(f.dir, 'missing-binary'), [], {
    cwd: f.dir,
    env: process.env,
    detached: false,
    stderr: 'capture',
  })
  const r = await settled
  assert.equal(r.exit.kind, 'spawn_error')
  assert.equal(r.output, '')
})
