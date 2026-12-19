/**
 * recall-merge-sweeper single-sweeper lock = the shared pid-file claim (scripts/lib/pid-claim.mts). The hand-rolled
 * lock it replaces created the file empty (`wx`) before writing the pid, so a contender reading in that window saw
 * pid 0 ("dead") and unlinked a live holder's lock; and its release unlinked unconditionally, so a sweeper whose lock
 * had been reclaimed deleted the NEW holder's lock on exit (two sweepers on one queue). Real process: the actual CLI
 * against a state dir under the gitignored `.kovo/` scratch dir (main-red.lock makes the sweep a no-mutation yield).
 */
import { test, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCRIPT = join(REPO_ROOT, 'scripts', 'recall-merge-sweeper.mjs')
const sw = await import(pathToFileURL(SCRIPT).href)

function stateDir(t: TestContext) {
  const scratch = join(REPO_ROOT, '.kovo', 'test-scratch')
  mkdirSync(scratch, { recursive: true })
  const dir = mkdtempSync(join(scratch, 'sweep-lock-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return { dir, lock: join(dir, 'recall-merge-sweeper.lock') }
}
const deadPid = () => spawnSync(process.execPath, ['-e', '0']).pid as number
const sweep = (dir: string) =>
  spawnSync(
    process.execPath,
    [SCRIPT, 'once', '--json', '--state-dir', dir, '--queue', join(dir, 'q.json')],
    { encoding: 'utf8', timeout: 4000, env: { ...process.env, KOVO_GATE_STATE_DIR: dir } },
  )

test('release never removes a lock another sweeper reclaimed meanwhile', t => {
  const { dir, lock } = stateDir(t)
  const release = sw.acquireSweepLock(dir)
  assert.ok(release)
  assert.equal(readFileSync(lock, 'utf8'), `${process.pid}\n`)
  writeFileSync(lock, `${process.ppid}\n`) // reclaimed by another (live) sweeper
  release()
  assert.equal(readFileSync(lock, 'utf8'), `${process.ppid}\n`, 'the new holder keeps its lock')
})

test('CLI: a live foreign holder keeps the lock; a dead holder is reclaimed and released on exit', t => {
  const { dir, lock } = stateDir(t)
  writeFileSync(join(dir, 'main-red.lock'), 'red\n')
  writeFileSync(lock, `${process.pid}\n`)
  const busy = sweep(dir)
  assert.equal(busy.status, 0, busy.stderr)
  assert.match(busy.stderr, /another sweeper holds the lock/)
  assert.equal(readFileSync(lock, 'utf8'), `${process.pid}\n`)

  writeFileSync(lock, `${deadPid()}\n`)
  const ran = sweep(dir)
  assert.equal(ran.status, 0, ran.stderr)
  assert.equal(JSON.parse(ran.stdout).action, 'YIELD_RED_MAIN')
  assert.equal(existsSync(lock), false, 'released on exit')
})
