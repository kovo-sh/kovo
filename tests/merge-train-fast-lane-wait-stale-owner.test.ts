/**
 * The fast-lane wait marker (`<gate>/fast-lane-wait.json`) is live only while its boot-safe owner is: a marker whose
 * pid was reused (another start time) or that was written on another boot never makes consumers yield, so a fast
 * lane killed by a signal or a reboot cannot park the merge train forever. A real `merge-queue-daemon.mjs --fast-lane`
 * child SIGTERMed while it waits for the consumer flock removes its own marker and exits 143; once the wait is withdrawn
 * (flock taken) the trap is gone, so a SIGTERM kills a fast lane blocked in synchronous merge-batch work at once.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { fileURLToPath } from 'node:url'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { spawnExitSettled } from '../scripts/lib/exit-settled-spawn.mts'
import {
  fastLaneWaitPath,
  readFastLaneWait,
  writeFastLaneWait,
} from '../scripts/lib/merge-train-fast-lane-wait.mts'
import { acquireQueueLock } from '../scripts/lib/merge-train-queue-store.mts'

const WAIT_MODULE = new URL('../scripts/lib/merge-train-fast-lane-wait.mts', import.meta.url).href
const DAEMON = fileURLToPath(new URL('../scripts/merge-queue-daemon.mjs', import.meta.url))
const linux = existsSync('/proc/self/stat') && existsSync('/proc/sys/kernel/random/boot_id')

function stateDir(t: TestContext): string {
  const dir = mkdtempSync(join(tmpdir(), 'fast-lane-wait-owner-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** A marker naming this (alive) process's pid with the given owner identity. */
function marker(dir: string, owner: unknown): void {
  const rec = {
    schema: 'kovo.merge-train.fast-lane-wait/v1',
    pid: process.pid,
    since: 'now',
    branches: ['agents/fast'],
    holderPid: null,
    owner,
  }
  writeFileSync(fastLaneWaitPath(dir), `${JSON.stringify(rec)}\n`)
}

test(
  'a marker whose live pid carries another start time (reused pid) is ignored',
  { skip: !linux },
  t => {
    const dir = stateDir(t)
    const me = bootIdentity(process.pid)
    assert.ok(me.pidStart, 'this process has a readable start time')
    marker(dir, { ...me, pidStart: String(Number(me.pidStart) + 1) })
    assert.equal(readFastLaneWait(dir), null)
  },
)

test('a marker written on another boot is ignored', { skip: !linux }, t => {
  const dir = stateDir(t)
  marker(dir, { ...bootIdentity(process.pid), bootId: 'another-boot-id' })
  assert.equal(readFastLaneWait(dir), null)
})

test('a marker whose owner identity matches is live', t => {
  const dir = stateDir(t)
  writeFastLaneWait(dir, { since: 'now', branches: ['agents/fast'], holderPid: null })
  const w = readFastLaneWait(dir)
  assert.ok(w)
  assert.equal(w.pid, process.pid)
  assert.deepEqual(w.owner, bootIdentity(process.pid))
})

test('a marker written before owner identities keeps the pid probe', t => {
  const dir = stateDir(t)
  marker(dir, undefined)
  assert.equal(readFastLaneWait(dir)?.owner, null)
})

test('a --fast-lane child SIGTERMed while waiting for the flock leaves no marker', async t => {
  const root = stateDir(t)
  const state = join(root, 'state')
  const repo = join(root, 'repo')
  mkdirSync(state)
  mkdirSync(repo)
  const env: NodeJS.ProcessEnv = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_)/.test(k)),
    ),
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_MERGE_NO_PUSH: '1',
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
  }
  assert.equal(spawnSync('git', ['init', '-q', '-b', 'main', repo], { env }).status, 0)
  const held = acquireQueueLock(join(state, 'merge-queue.lock'), 0)
  assert.ok(held, 'the test holds the consumer flock (the running batch)')
  t.after(() => held.release())
  const { child, settled } = spawnExitSettled(
    process.execPath,
    [DAEMON, '--fast-lane', 'agents/fast', '--no-push', '--repo', repo],
    { cwd: repo, env, detached: false, stderr: 'capture' },
  )
  let exited = false
  void settled.then(() => (exited = true))
  const file = fastLaneWaitPath(state)
  while (!existsSync(file) && !exited) await delay(20)
  assert.ok(!exited, 'the fast lane is waiting on the held flock')
  assert.equal(JSON.parse(readFileSync(file, 'utf8')).pid, child.pid)
  process.kill(child.pid!, 'SIGTERM')
  const r = await settled
  assert.deepEqual(r.exit, { kind: 'exited', code: 143 }, r.output)
  assert.equal(existsSync(file), false, `the SIGTERMed fast lane removed its marker:\n${r.output}`)
})

test('a SIGTERM after the wait is withdrawn kills a fast lane blocked in sync work at once', async t => {
  const dir = stateDir(t)
  const held = join(dir, 'held')
  // The flock is taken (wait withdrawn), then the thread blocks like a spawnSync merge-batch.
  const script = [
    "import { writeFileSync } from 'node:fs'",
    `import { clearFastLaneWait, writeFastLaneWait } from ${JSON.stringify(WAIT_MODULE)}`,
    `const dir = ${JSON.stringify(dir)}`,
    `writeFastLaneWait(dir, { since: 'now', branches: ['agents/fast'], holderPid: null })`,
    'clearFastLaneWait(dir)',
    `writeFileSync(${JSON.stringify(held)}, '')`,
    'Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 3000)',
    "process.stdout.write('landed\\n')",
  ].join('\n')
  const { child, settled } = spawnExitSettled(
    process.execPath,
    ['--input-type=module', '-e', script],
    { cwd: dir, env: process.env, detached: false, stderr: 'capture' },
  )
  let exited = false
  void settled.then(() => (exited = true))
  while (!existsSync(held) && !exited) await delay(10)
  assert.ok(!exited, 'the child reached its blocking work')
  process.kill(child.pid!, 'SIGTERM')
  const r = await settled
  assert.deepEqual(r.exit, { kind: 'signaled', signal: 'SIGTERM' }, r.output)
  assert.ok(
    !r.output.includes('landed'),
    `the SIGTERM was deferred past the blocking work:\n${r.output}`,
  )
  assert.equal(existsSync(fastLaneWaitPath(dir)), false)
})
