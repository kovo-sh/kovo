/**
 * Waiting `--after-branch` dispatchers cost almost nothing (real git, loopback bare origin; the 20 idle ones wait in this
 * process on timers that the test moves, the others are processes):
 *  - 20 idle waiters share one `git fetch` per window and ask git nothing else while no ref moves;
 *  - a landing wakes the waiter of that branch within 2 s although its poll is a minute away, and no other one;
 *  - a SIGKILLed holder of the shared fetch lock never blocks the next fetch;
 *  - a landing verdict is judged again exactly when one of its refs names another sha.
 */
// @watches-folder: a landing wakes its waiter through a watched folder, long before the next poll
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import {
  awaitDispatchQueue,
  QUEUE_WAIT_TIMEOUT_EXIT_CODE,
} from '../scripts/lib/kovo-dispatch-lease-queue.mts'
import { failFastDispatchQueue } from '../scripts/lib/kovo-dispatch-resume.mts'
import { spawnGitRun } from '../scripts/lib/landed-on-main.mts'
import { createLandingMemo } from '../scripts/lib/landing-judge-memo.mts'
import { JITTER_FLOOR } from '../scripts/lib/path-wake.mts'
import { refreshMain } from '../scripts/lib/shared-main-fetch.mts'
import { startForTest } from './helpers/spawn-async.ts'

const LIB = join(import.meta.dirname, '..', 'scripts', 'lib')
const root = mkdtempSync(join(tmpdir(), 'kovo-idle-queue-'))
after(() => rmSync(root, { recursive: true, force: true }))
const sleep = (ms: number) => new Promise(r => setTimeout(r, ms))
async function until(what: string, ms: number, ok: () => boolean): Promise<number> {
  const t0 = Date.now()
  while (!ok()) {
    assert.ok(Date.now() - t0 < ms, `timed out: ${what}`)
    await sleep(25)
  }
  return Date.now() - t0
}
const realGit = spawnSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).stdout.trim()

/** A checkout with a bare origin, `agents/a` and `agents/b` one commit ahead of main, and a logging git on PATH. */
function sandbox(name: string) {
  const dir = join(root, name)
  const repo = join(dir, 'repo')
  const origin = join(dir, 'origin.git')
  const state = join(dir, 'state')
  const bin = join(dir, 'bin')
  const gitLog = join(dir, 'git.log')
  for (const d of [repo, bin, join(state, 'dag-runs')]) mkdirSync(d, { recursive: true })
  const id = ['-c', 'user.name=t', '-c', 'user.email=t@example.test']
  const git = (cwd: string, ...args: string[]) => {
    const r = spawnSync(realGit, ['-C', cwd, ...id, ...args], { encoding: 'utf8' })
    assert.equal(r.status, 0, `git ${args.join(' ')}: ${r.stderr}`)
    return r.stdout.trim()
  }
  git(repo, 'init', '-q', '-b', 'main')
  git(repo, 'commit', '-q', '--allow-empty', '-m', 'base')
  for (const b of ['a', 'b'])
    git(
      repo,
      'branch',
      `agents/${b}`,
      git(repo, 'commit-tree', '-p', 'HEAD', '-m', b, 'HEAD^{tree}'),
    )
  git(dir, 'clone', '-q', '--bare', repo, origin)
  git(repo, 'remote', 'add', 'origin', origin)
  git(repo, 'fetch', '-q', 'origin')
  const shim = join(bin, 'git')
  writeFileSync(
    shim,
    `#!/bin/sh
printf '%s\\t%s\\t%s\\n' "$NOW" "$(cat '${state}'/main-fetch/*.json 2>/dev/null)" "$*" >> '${gitLog}'
exec '${realGit}' "$@"
`,
  )
  chmodSync(shim, 0o755)
  writeFileSync(gitLog, '')
  const env: Record<string, string | undefined> = {
    HOME: dir,
    // Bytecode only: every waiter otherwise compiles the same modules from source.
    NODE_COMPILE_CACHE: process.env.NODE_COMPILE_CACHE || join(root, 'compile-cache'),
    KOVO_STATE_DIR: state,
    PATH: `${bin}:${process.env.PATH ?? ''}`,
  }
  const waiter = join(dir, 'waiter.mts')
  writeFileSync(
    waiter,
    `const [branch, repoDir, stateDir, pollMs] = process.argv.slice(2)
const { awaitDispatchQueue } = await import(${JSON.stringify(join(LIB, 'kovo-dispatch-lease-queue.mts'))})
const { failFastDispatchQueue } = await import(${JSON.stringify(join(LIB, 'kovo-dispatch-resume.mts'))})
const say = line => console.log(line)
const opts = { jobs: [{ stream: 'w' + process.pid }], afterBranches: [branch], queuePollMs: Number(pollMs) }
const deps = { env: process.env, repoDir, stateDir, say, pollMs: Number(pollMs), failedExit: ${QUEUE_WAIT_TIMEOUT_EXIT_CODE} }
process.exit(await failFastDispatchQueue([branch], deps, s => awaitDispatchQueue(opts, { repoDir, stateDir, say }, s)))
`,
  )
  const start = (t: TestContext, branch: string, pollMs: number) => {
    const args = [waiter, branch, repo, join(state, 'dag-runs'), String(pollMs)]
    const run = startForTest(t, process.execPath, args, { cwd: dir, env: env as NodeJS.ProcessEnv })
    return { ...run, parked: () => run.output().includes('QUEUE_WAIT') }
  }
  /** Every git call: when it ran (`NOW`, the clock of the 20 idle waiters), and the shared fetch stamp it saw on disk (the previous fetch's, for a fetch). */
  const calls = () =>
    readFileSync(gitLog, 'utf8')
      .split('\n')
      .filter(Boolean)
      .map(l => {
        const [at, stamp = '', line = ''] = l.split('\t')
        return { at: Number(at), stamp, fetch: line.includes('fetch origin main'), line }
      })
  return { repo, origin, state, env, gitLog, git, start, calls }
}

describe('idle --after-branch waiters', () => {
  it('20 waiters: one fetch per window, no other git call while nothing moves', async t => {
    const s = sandbox('idle')
    const pollMs = 2_000
    const own = process.env
    t.after(() => void (process.env = own))
    process.env = { ...own, ...s.env }
    const listeners = process.getMaxListeners()
    process.setMaxListeners(0) // each waiter releases its place at exit
    t.after(() => process.setMaxListeners(listeners))
    t.mock.timers.enable({ apis: ['setTimeout', 'Date'], now: Date.now() })
    const out = Array.from({ length: 20 }, () => '')
    const ended = out.map((_, i) => {
      const say = (line: string) => void (out[i] += line)
      const at = { repoDir: s.repo, stateDir: join(s.state, 'dag-runs'), say }
      const opts = {
        ...{ jobs: [{ stream: `w${i}` }], afterBranches: ['agents/a'] },
        ...{ queuePollMs: pollMs, queueMaxWaitSec: 600 },
      }
      const now = Date.now
      const onDropped = () => assert.fail('no producer failed')
      const deps = { ...at, env: process.env, pollMs, now, onDropped, failedExit: 1 }
      return failFastDispatchQueue(['agents/a'], deps, stop => awaitDispatchQueue(opts, at, stop))
    })
    /** Moves the clock in small steps, and lets everybody who woke finish their look, until `ok`. */
    const pass = async (what: string, ok: () => boolean) => {
      for (let moved = 0; !ok(); moved += 20) {
        assert.ok(moved < 60_000, `timed out: ${what}`)
        process.env.NOW = String(Date.now())
        t.mock.timers.tick(0)
        for (let i = 0; i < 5; i++) await new Promise(setImmediate)
        t.mock.timers.tick(20)
      }
    }
    await pass('20 parked waiters', () => out.every(o => o.includes('QUEUE_WAIT')))
    // Every waiter judges twice, the second time with the tip it saw off main. The ancestry read ends a judgment, so the
    // quiet window opens after the last one.
    const judged = () => s.calls().filter(c => c.line.includes('merge-base ')).length
    await pass('every waiter has judged twice', () => judged() >= 2 * out.length)
    writeFileSync(s.gitLog, '')
    // The window closes on the fourth safety fetch: four span three windows, longer than every waiter's longest poll.
    const fetches = () => s.calls().filter(c => c.fetch)
    await pass('the safety fetch keeps running', () => fetches().length >= 4)
    assert.deepEqual(
      s
        .calls()
        .filter(c => !c.fetch)
        .map(c => c.line),
      [],
      'nothing moved: git is asked nothing',
    )
    // Measured from the start the previous fetch recorded.
    const windowMs = pollMs * JITTER_FLOOR
    const seen = fetches()
    const ages = seen.map(c => c.at - (JSON.parse(c.stamp) as { startedAt: number }).startedAt)
    assert.ok(
      ages.every(age => age >= windowMs),
      `one fetch per ${windowMs} ms window: stamp ages ${ages.join(',')}`,
    )
    assert.equal(new Set(seen.map(c => c.stamp)).size, seen.length, 'one fetch per expired stamp')
    t.mock.timers.tick(600_000)
    assert.deepEqual(new Set(await Promise.all(ended)), new Set([QUEUE_WAIT_TIMEOUT_EXIT_CODE]))
  })

  it('a landing wakes its waiter within 2 s of a one-minute poll, and only that one', async t => {
    const s = sandbox('landing')
    const [a, b] = [s.start(t, 'agents/a', 60_000), s.start(t, 'agents/b', 60_000)]
    await until('both parked', 30_000, () => a.parked() && b.parked())
    // The train lands agents/a on origin only: the waiter has to fetch it.
    const o = s.origin
    const merge = [
      'commit-tree',
      '-p',
      'main',
      '-p',
      'agents/a',
      '-m',
      'Merge agents/a',
      'main^{tree}',
    ]
    const landed = s.git(o, ...merge)
    s.git(o, 'update-ref', 'refs/heads/main', landed)
    appendFileSync(join(s.state, 'main-landings.jsonl'), `${JSON.stringify({ sha: landed })}\n`)
    const ms = await until('agents/a released', 10_000, () => a.output().includes('QUEUE_READY'))
    assert.ok(ms < 2_000, `woken after ${ms} ms`)
    await sleep(300)
    assert.ok(!b.output().includes('QUEUE_READY'), b.output())
    assert.equal(b.child.exitCode, null, 'agents/b keeps waiting')
  })
})

describe('the shared origin/main fetch', () => {
  it('takes over the lock of a SIGKILLed holder, and shares a fresh result', async t => {
    const s = sandbox('lock')
    const env = { ...s.env }
    const o = { git: spawnGitRun(s.repo), repoDir: s.repo, env, maxAgeMs: 60_000 }
    assert.deepEqual(await refreshMain(o), { kind: 'fresh' })
    const dir = join(s.state, 'main-fetch')
    const stamp = join(
      dir,
      readdirSync(dir).find(f => f.endsWith('.json'))!,
    )
    const before = readFileSync(stamp, 'utf8')
    assert.deepEqual(await refreshMain(o), { kind: 'fresh' })
    assert.equal(readFileSync(stamp, 'utf8'), before, 'inside the window: the stamp is reused')
    rmSync(stamp)
    const hold = `const { withFileLock } = await import(${JSON.stringify(join(LIB, 'file-lock.mts'))})
await withFileLock(${JSON.stringify(stamp)}, () => new Promise(() => setInterval(() => {}, 1000)),
  { staleMs: 120000, timeoutMs: 0, retryMs: 1, label: 't', busyCode: 'B' })`
    const at = { cwd: root, env: process.env }
    const { child: holder } = startForTest(
      t,
      process.execPath,
      ['--input-type=module', '-e', hold],
      at,
    )
    await until('the holder has the lock', 10_000, () => existsSync(`${stamp}.lock`))
    assert.deepEqual(await refreshMain(o), { kind: 'in_flight' }, 'a live holder is not waited for')
    const gone = new Promise(r => holder.once('exit', r))
    holder.kill('SIGKILL')
    await gone
    assert.deepEqual(await refreshMain(o), { kind: 'fresh' })
    assert.ok(existsSync(stamp), 'the next caller fetched')
  })

  it('reports a failed fetch to every caller of the window', async () => {
    const s = sandbox('failed')
    rmSync(s.origin, { recursive: true })
    const o = { git: spawnGitRun(s.repo), repoDir: s.repo, env: s.env, maxAgeMs: 60_000 }
    assert.equal((await refreshMain(o)).kind, 'failed')
    assert.equal((await refreshMain(o)).kind, 'failed', 'from the stamp')
  })
})

describe('landing memo', () => {
  it('judges again when a ref names another sha, not when refs are only packed', () => {
    const s = sandbox('memo')
    const memo = createLandingMemo(s.repo)
    const refs = ['refs/heads/agents/a', 'refs/heads/main', 'refs/heads/absent']
    let judged = 0
    const ask = (inputs = '') => memo.judge('a', refs, inputs, () => ++judged)
    assert.deepEqual([ask(), ask()], [1, 1])
    s.git(s.repo, 'pack-refs', '--all', '--prune')
    assert.equal(ask(), 1, 'the same shas, now packed')
    s.git(s.repo, 'update-ref', 'refs/heads/agents/a', 'agents/b')
    assert.equal(ask(), 2, 'the tip moved')
    s.git(s.repo, 'update-ref', 'refs/heads/absent', 'main')
    assert.equal(ask(), 3, 'an absent ref appeared')
    assert.equal(ask('other inputs'), 4)
    const linked = join(root, 'memo', 'linked')
    s.git(s.repo, 'worktree', 'add', '-q', '--detach', linked)
    const other = createLandingMemo(linked)
    const askLinked = () => other.judge('a', refs, '', () => ++judged)
    assert.deepEqual([askLinked(), askLinked()], [5, 5], 'a linked worktree reads the shared refs')
  })
})
