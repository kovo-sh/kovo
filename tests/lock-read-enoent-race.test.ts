/**
 * Lock / owner / marker reads go through one ENOENT-safe read (`readFileTextOrNull`, `readLockFile`, `readRedLock`),
 * never `existsSync(p) ? readFileSync(p) : …`: that pair throws ENOENT when the file is released between the two
 * calls (it crashed next-council-gate, merge-queue-daemon --status and post-merge-full-sweep). Real processes hold
 * and churn the real files (< 5s).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { readRecallSprintLock } from '../scripts/lib/coord-backlog-drainer-sprint-lock.mts'
import { readFileTextOrNull } from '../scripts/lib/file-lock.mts'
import { spawnDisposable } from './helpers/disposable.ts'

const ROOT = join(import.meta.dirname, '..')

function scratch(t: TestContext, tag: string): string {
  const dir = mkdtempSync(join(tmpdir(), `lock-read-enoent-${tag}-`))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

test('readFileTextOrNull: text when present, null when missing, rethrows EISDIR', t => {
  const dir = scratch(t, 'prim')
  const file = join(dir, 'owner')
  assert.equal(readFileTextOrNull(file), null)
  writeFileSync(file, 'pid=1\n')
  assert.equal(readFileTextOrNull(file), 'pid=1\n')
  assert.throws(
    () => readFileTextOrNull(dir),
    (err: NodeJS.ErrnoException) => err.code === 'EISDIR',
  )
})

test('the sprint-lock read never throws while another process creates and removes the lock', async t => {
  const dir = scratch(t, 'churn')
  const lock = join(dir, 'recall-sprint-lock.json')
  const churn = `const fs = require('node:fs'); const end = Date.now() + 600
    while (Date.now() < end) { fs.writeFileSync(${JSON.stringify(lock)}, '{"active":true}'); fs.rmSync(${JSON.stringify(lock)}, { force: true }) }`
  const { child } = spawnDisposable(t, process.execPath, ['-e', churn], { stdio: 'ignore' })
  const exited = new Promise<number | null>(res => child.once('exit', res))
  const kinds = new Set<string>()
  let reads = 0
  while (child.exitCode === null) {
    kinds.add(readRecallSprintLock(dir).kind) // the old exists-then-read threw ENOENT here
    reads++
    await new Promise(res => setImmediate(res))
  }
  assert.equal(await exited, 0)
  assert.ok(reads > 0)
  for (const kind of kinds) assert.ok(kind === 'active' || kind === 'inactive', kind)
})

test('merge-queue-daemon --status: a held queue lock whose owner file is gone reports owner unknown', async t => {
  const dir = scratch(t, 'daemon')
  const repo = join(dir, 'repo')
  const state = join(dir, 'state')
  mkdirSync(state)
  spawnSync('git', ['init', '-q', '-b', 'main', repo])
  spawnSync('git', [
    '-C',
    repo,
    '-c',
    'user.name=t',
    '-c',
    'user.email=t@t',
    'commit',
    '-q',
    '--allow-empty',
    '-m',
    'i',
  ])
  const lock = join(state, 'merge-queue.lock')
  // A real flock holder (another process), so the daemon's own probe fails and it reads `<lock>.owner`.
  const holder = spawnDisposable(t, 'flock', ['-n', lock, 'sh', '-c', 'echo held; exec sleep 30'], {
    stdio: ['ignore', 'pipe', 'ignore'],
  }).child
  await new Promise<void>((res, rej) => {
    holder.stdout?.once('data', () => res())
    holder.once('exit', code =>
      rej(new Error(`flock holder exited ${code} before holding the queue lock`)),
    )
  })
  const env = { ...process.env, HOME: dir, KOVO_STATE_DIR: state, KOVO_GATE_STATE_DIR: state }
  const status = () => {
    const r = spawnSync(
      process.execPath,
      ['scripts/merge-queue-daemon.mjs', '--status', '--json', '--repo', repo],
      { cwd: ROOT, env, encoding: 'utf8' },
    )
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout) as { queueLockHeld: boolean; queueLockOwner: string | null }
  }
  writeFileSync(`${lock}.owner`, `pid=${holder.pid}\nsince=x\nnonce=secret\n`)
  const owned = status()
  assert.equal(owned.queueLockHeld, true)
  assert.equal(
    owned.queueLockOwner,
    `pid=${holder.pid}\nsince=x`,
    'owner shown, nonce never published',
  )
  rmSync(`${lock}.owner`) // released between the probe and the owner read
  const vanished = status()
  assert.equal(vanished.queueLockHeld, true)
  assert.equal(vanished.queueLockOwner, 'unknown')
})
