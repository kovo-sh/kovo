/**
 * The wait before the drainer tries a job again has one writer at a time, and a kill between its two writes loses nothing.
 * After a self-reload the old drainer still settles its own dispatches beside the new one, so two processes write the
 * waits. Each settler here is a real process over its own temporary state folder and repository.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import { pathToFileURL } from 'node:url'
import { readBacklog } from '../scripts/lib/coord-backlog.mts'
import { releaseAbandonedClaims } from '../scripts/lib/coord-backlog-drainer-claims.mts'
import {
  readRequeueState,
  requeueStatePath,
} from '../scripts/lib/coord-backlog-drainer-requeue.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { RunScope } from '../src/server/core/fx/run-scope.ts'
import { spawnDisposable } from '../src/server/runtime/disposable-handles.ts'
import { compileCacheEnv } from './helpers/drainer-fixture.ts'

const timeout = 60_000 // Hang guard, never a speed budget.
const STAMP = '2026-12-15T00:00:00.000Z'
const LIB = pathToFileURL(
  join(import.meta.dirname, '../scripts/lib/coord-backlog-drainer-requeue.mts'),
).href

/**
 * Settles one ended dispatch. `HOLD`: before it writes the waits it says `<id>.writes` and goes on once `go` exists.
 * It says `<id>.waits` when it finds the backlog's lock taken. `KILL`: it kills itself after it wrote the waits.
 */
const SETTLER = `
import fs from 'node:fs'
import { syncBuiltinESMExports } from 'node:module'
const { HOLD, KILL, INPUT } = process.env
const input = JSON.parse(INPUT)
const say = word => fs.writeFileSync(input.stateDir + '/' + input.ids[0] + '.' + word, '')
const { renameSync, linkSync } = fs
fs.renameSync = (from, to) => {
  const waits = String(to).endsWith('drainer-requeue.json')
  if (waits && HOLD) {
    say('writes')
    while (!fs.existsSync(input.stateDir + '/go')) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 5)
  }
  renameSync(from, to)
  if (waits && KILL) process.kill(process.pid, 'SIGKILL')
}
fs.linkSync = (from, to) => {
  try {
    linkSync(from, to)
  } catch (err) {
    if (String(to).endsWith('coord-backlog.jsonl.lock')) say('waits')
    throw err
  }
}
syncBuiltinESMExports()
const { settleDispatchExit } = await import(${JSON.stringify(LIB)})
settleDispatchExit({ ...input, now: Date.now() })
`

const WAITED = { code: 75, row: 'failed | 75 | 0 | exclusive-wait-timeout' }
const UNATTESTED = { code: 1, row: 'failed | 1 | 0 | premerge-head-unattested' }

function fixture(t: TestContext, ...ids: readonly string[]) {
  const scope = new RunScope()
  t.after(() => scope.dispose())
  const dir = mkdtempSync(join(tmpdir(), 'kovo-drainer-retry-'))
  scope.defer(() => rmSync(dir, { recursive: true, force: true }))
  const [backlog, repoDir] = [join(dir, 'coord-backlog.jsonl'), join(dir, 'repo')]
  const row = (id: string) => ({
    ...{ id, source: 'defensive-qa', track: 'qa', priority: 'p1', urgency: 'pull' },
    ...{ summary: 'Check the fixture contracts.', files: [`notes/${id}.md`], status: 'claimed' },
    ...{ claimedBy: 'coord-backlog-drainer', createdAt: STAMP, updatedAt: STAMP },
  })
  const claimAgain = () =>
    writeFileSync(backlog, ids.map(id => `${JSON.stringify(row(id))}\n`).join(''))
  claimAgain()
  writeFileSync(join(dir, 'settler.mjs'), SETTLER)
  const git = (...args: string[]) => {
    const who = ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid']
    const r = spawnSync('git', ['-C', repoDir, ...who, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, r.stderr)
  }
  mkdirSync(repoDir)
  git('init', '-q', '-b', 'main')
  git('commit', '-q', '--allow-empty', '-m', 'start')
  const env = { ...suiteStateEnv(dir), ...compileCacheEnv(), HOME: dir, TMPDIR: dir }
  const logOf = (id: string, end: string) =>
    `[kovo-dispatch] DAG_DONE exit=1 jobs=1\nID | KIND | STATUS\n${id} | job | ${end}\n`
  const settle = (id: string, end: typeof WAITED, vars: NodeJS.ProcessEnv = {}) => {
    const input = {
      ...{ code: end.code, ids: [id], stdout: logOf(id, end.row), backlog, repoDir },
      ...{ launches: null, stateDir: dir, trainQueue: join(dir, 'merge-train-queue.json') },
    }
    const { child } = spawnDisposable(scope, process.execPath, [join(dir, 'settler.mjs')], {
      env: { ...env, INPUT: JSON.stringify(input), ...vars },
      stdio: ['ignore', 'inherit', 'inherit'],
    })
    const ended = new Promise<NodeJS.Signals | number | null>(done =>
      child.once('exit', (code, signal) => done(signal ?? code)),
    )
    return { child, ended }
  }
  /** The wave's manifest and the log of its dispatch, as a drainer leaves them. */
  const ran = (id: string, end: string) => {
    const wave = join(dir, 'coord-backlog-drainer', id)
    mkdirSync(wave, { recursive: true })
    writeFileSync(join(wave, 'wave.dag.json'), JSON.stringify({ jobs: [{ stream: id }] }))
    writeFileSync(join(wave, 'dispatch.stdout.log'), logOf(id, end))
  }
  const waits = () => readRequeueState(requeueStatePath(dir))
  const release = () =>
    releaseAbandonedClaims({ env, backlog, repoDir, stateDir: dir, running: new Set() })
  return { dir, claimAgain, git, settle, ran, waits, release, rows: () => readBacklog(backlog) }
}

test('two drainers settle at once: neither loses the wait of the other', { timeout }, async t => {
  const f = fixture(t, 'retry-a', 'retry-b')
  const until = async (...words: readonly string[]) => {
    while (!words.some(word => existsSync(join(f.dir, word)))) {
      assert.ok(!t.signal.aborted, `no ${words.join(' or ')}`)
      await sleep(5)
    }
  }
  const first = f.settle('retry-a', WAITED, { HOLD: '1' })
  await until('retry-a.writes')
  const second = f.settle('retry-b', WAITED)
  await Promise.race([until('retry-b.waits'), second.ended])
  writeFileSync(join(f.dir, 'go'), '')
  assert.deepEqual([await first.ended, await second.ended], [0, 0])
  assert.deepEqual(Object.keys(f.waits()).sort(), ['retry-a', 'retry-b'])
  assert.deepEqual(
    f.rows().map(r => r.status),
    ['open', 'open'],
  )
})

test(
  'killed between the wait and the row: a retry over its branch is not lost',
  { timeout },
  async t => {
    const f = fixture(t, 'retry-a')
    f.git('branch', 'agents/retry-a')
    f.ran('retry-a', UNATTESTED.row)
    assert.equal(await f.settle('retry-a', UNATTESTED, { KILL: '1' }).ended, 'SIGKILL')
    assert.equal(f.rows()[0]?.status, 'claimed')
    const before = f.waits()
    assert.deepEqual(f.release(), { ok: true, value: ['retry-a'] })
    assert.deepEqual(f.waits(), before)
  },
)

test('a retry that started and failed by itself waits for a person', { timeout }, async t => {
  const f = fixture(t, 'retry-a')
  f.git('branch', 'agents/retry-a')
  const spent = { exit75: 0, transient: 1, notBefore: Date.parse(STAMP) }
  const doc = { schema: 'kovo.drainer-requeue.v1', items: { 'retry-a': spent } }
  writeFileSync(requeueStatePath(f.dir), JSON.stringify(doc))
  f.ran('retry-a', 'failed | 1 | 0 | test-failed') // started after the wait, and nobody settled it
  assert.deepEqual(f.release(), { ok: true, value: [] })
  assert.equal(f.rows()[0]?.status, 'claimed')
})

test(
  'with every try used it waits for a person, and a good end forgets that',
  { timeout },
  async t => {
    const f = fixture(t, 'retry-a')
    for (const want of [1, 2, 3, 4]) {
      f.claimAgain()
      f.ran('retry-a', WAITED.row)
      assert.equal(await f.settle('retry-a', WAITED).ended, 0)
      assert.equal(f.waits()['retry-a']?.exit75, want)
      assert.equal(f.rows()[0]?.status, 'open')
    }
    f.claimAgain()
    f.ran('retry-a', WAITED.row)
    assert.equal(await f.settle('retry-a', WAITED).ended, 0)
    assert.deepEqual(f.release(), { ok: true, value: [] })
    assert.equal(f.rows()[0]?.status, 'claimed')
    assert.deepEqual(f.waits(), { 'retry-a': { exit75: 4, transient: 0, notBefore: 0 } })

    // A person opened it again, and its next dispatch was stopped before it could say how it ended.
    f.ran('retry-a', WAITED.row)
    rmSync(join(f.dir, 'coord-backlog-drainer', 'retry-a', 'dispatch.stdout.log'))
    assert.deepEqual(f.release(), { ok: true, value: ['retry-a'] })
    assert.equal(await f.settle('retry-a', { code: 0, row: 'ok | 0 | 0 | -' }).ended, 0)
    assert.deepEqual(f.waits(), {})
  },
)
