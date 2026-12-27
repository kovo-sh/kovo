/**
 * systemic-0b85c5c4ec (QA bug-hunt 8246a06db, P1): the merge-queue daemon's orphan sweep took the stream's repair claim
 * and recorded ITS OWN never-ending pid as the claim's holder. A sweep that then released without spawning (escalate,
 * unpreparable, refused mark) left that live pid recorded, so a `repair-owned` DAG waiter read "free flock, live
 * holder" as inconclusive and hung to its deadline. The sweep's broker claim now never records the daemon: a release
 * without a spawn keeps the prior (ended) holder record, and a spawn records the spawned dispatch's pid.
 * Real sweep, real claim flock, real git repo, real child process; only the process table and spawn are injected.
 */
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'
import { test, type TestContext } from 'node:test'
import {
  REPAIR_NO_LANDING_DETAIL,
  acquireBrokerClaim,
  awaitRepairOwnedLanding,
  repairClaimPath,
} from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { sweepOrphanRepairs } from '../scripts/lib/merge-train-orphan-sweep.mts'
import { spawnAsync } from './helpers/spawn-async.ts'

const q = {
  ...(await import(new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href)),
  ...(await import(new URL('../scripts/lib/merge-train-settlement.mts', import.meta.url).href)),
}

/** A pid whose process has already exited (the stream's previous, ended dispatcher). */
function deadPid(): number {
  const r = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  return Number(r.stdout)
}

function isAlive(pid: number): boolean {
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'EPERM'
  }
}

function fixture(t: TestContext, stream: string, status: string) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-sweep-holder-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  const state = join(root, 'state')
  const file = join(state, 'merge-train-queue.json')
  const branch = `agents/${stream}`
  const env: Record<string, string | undefined> = {
    ...Object.fromEntries(
      Object.entries(process.env).filter(([k]) => !/^(?:_?KOVO_|GIT_DIR|GIT_INDEX)/.test(k)),
    ),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 'Holder fixture',
    GIT_AUTHOR_EMAIL: 'holder@example.test',
    GIT_COMMITTER_NAME: 'Holder fixture',
    GIT_COMMITTER_EMAIL: 'holder@example.test',
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
  }
  const git = (...args: string[]) =>
    execFileSync('git', ['-C', repo, ...args], { encoding: 'utf8', env }).trim()
  mkdirSync(join(repo, 'src'), { recursive: true })
  git('init', '-q', '-b', 'main')
  writeFileSync(join(repo, 'src/keep.ts'), 'export const keep = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'base')
  const base = git('rev-parse', 'HEAD')
  git('checkout', '-q', '-b', branch)
  writeFileSync(join(repo, 'src/new.ts'), 'export const next = 1\n')
  git('add', '-A')
  git('commit', '-q', '-m', 'work')
  const sha = git('rev-parse', 'HEAD')
  git('checkout', '-q', 'main')
  const lease = { kind: 'owner', globs: ['src/**'], allowLedgers: false }
  q.enqueueBranch({ branch, sha, stream, lease }, { file, env })
  q.markFailed(branch, sha, { file, status, reason: 'bounced before the gate', mainSha: base })
  // The stream's previous dispatcher claimed it, recorded itself, and ended.
  const lock = repairClaimPath(stream, env)
  mkdirSync(dirname(lock), { recursive: true })
  const priorHolder = `pid=${deadPid()}\n`
  writeFileSync(`${lock}.holder`, priorHolder)

  const says: string[] = []
  const sweep = (spawnDispatch: () => number) =>
    sweepOrphanRepairs({
      repo,
      intervalMs: 0,
      env,
      file,
      say: l => says.push(l),
      processTable: () => [],
      kernelDiff: () => [],
      spawnDispatch,
    })
  /** A repair-owned DAG waiter on the stream (no ticket for its branch: the owner's claim decides). */
  const wait = async () => {
    let now = 0
    const lines: string[] = []
    const r = await awaitRepairOwnedLanding(
      'n1',
      { stream, branch: `agents/${stream}-waiter` },
      {
        repoRoot: repo,
        env,
        say: l => lines.push(l),
        now: () => (now += 1000),
        sleep: async () => {},
        lockTimeoutMs: 5000,
        lockPollMs: 1,
      },
    )
    return { r, lines }
  }
  return { root, env, lock, priorHolder, says, sweep, wait }
}

test('a sweep that escalates without spawning leaves the waiter a conclusive owner-done', async t => {
  const f = fixture(t, 'app-escalate', 'GATE_FAILED') // no gate log: pre_gate_block escalation, nothing spawns
  const spawned: number[] = []
  assert.deepEqual(
    f.sweep(() => (spawned.push(1), 1)),
    [],
  )
  assert.equal(spawned.length, 0)
  assert.ok(
    f.says.some(l => l.includes('ORPHAN_REPAIR_ESCALATED')),
    f.says.join('\n'),
  )
  assert.equal(
    readFileSync(`${f.lock}.holder`, 'utf8'),
    f.priorHolder,
    'the daemon never records itself as the claim holder',
  )
  const { r, lines } = await f.wait()
  assert.deepEqual(
    r,
    { status: 'failed', exit: 1, detail: REPAIR_NO_LANDING_DETAIL },
    lines.join('\n'),
  )
})

test('clean twin: a sweep that spawns records the child, and the waiter waits while it lives', async t => {
  const f = fixture(t, 'app-spawn', 'STATIC_COLLISION')
  // The spawned repair dispatch: a live child (process group torn down by the helper) that reports its pid.
  const pidFile = join(f.root, 'child.pid')
  const stop = new AbortController()
  const script = `require('fs').writeFileSync(${JSON.stringify(pidFile)}, String(process.pid)); setInterval(() => {}, 1000)`
  const exited = spawnAsync(t, process.execPath, ['-e', script], {
    cwd: f.root,
    signal: stop.signal,
  })
  while (!existsSync(pidFile) || !readFileSync(pidFile, 'utf8')) await delay(10)
  const pid = Number(readFileSync(pidFile, 'utf8'))
  const jobs = f.sweep(() => pid)
  assert.equal(jobs.length, 1, f.says.join('\n'))
  assert.equal(jobs[0].pid, pid)
  assert.match(readFileSync(`${f.lock}.holder`, 'utf8'), new RegExp(`^pid=${pid}$`, 'm'))
  const live = await f.wait()
  assert.notEqual(live.r.detail, REPAIR_NO_LANDING_DETAIL, live.lines.join('\n'))
  assert.ok(
    live.lines.some(l => l.includes(`released by live owner pid=${pid}`)),
    live.lines.join('\n'),
  )
  // Once the spawned owner ends, the same claim reads owner-done.
  stop.abort()
  await assert.rejects(exited, /aborted/)
  while (isAlive(pid)) await delay(10)
  const ended = await f.wait()
  assert.equal(ended.r.detail, REPAIR_NO_LANDING_DETAIL, ended.lines.join('\n'))
})

test('a hand-off that throws after its child took the claim never restores the ended prior holder', async t => {
  // pmr-5f12af3676f5: spawn() can throw after the detached child is alive (post-spawn bookkeeping). The child has
  // taken the claim, recorded itself and released it between passes; restoring the prior (ended) holder would read
  // as owner-done and fail the waiter REPAIR_NO_LANDING while the repair owner still runs.
  const f = fixture(t, 'app-late-throw', 'STATIC_COLLISION')
  const pidFile = join(f.root, 'child.pid')
  const claimMod = new URL('../scripts/lib/kovo-dispatch-repair-claim.mts', import.meta.url).href
  const script = [
    `const { writeFileSync } = await import('node:fs');`,
    `const { acquireRepairClaim } = await import(${JSON.stringify(claimMod)});`,
    `const c = acquireRepairClaim('app-late-throw');`,
    `if (!c) process.exit(3);`,
    `c.release();`,
    `writeFileSync(${JSON.stringify(pidFile)}, String(process.pid));`,
    `setInterval(() => {}, 1000);`,
  ].join('\n')
  const stop = new AbortController()
  const claim = acquireBrokerClaim('app-late-throw', { env: f.env })
  assert.ok(claim)
  let childPid = 0 // the live child (repair owner) that takes the claim during the hand-off
  let exited: Promise<unknown> = Promise.resolve()
  await assert.rejects(async () =>
    claim.handOff(() => {
      exited = spawnAsync(t, process.execPath, ['--input-type=module', '-e', script], {
        cwd: f.root,
        env: f.env,
        signal: stop.signal,
      })
      // The live child takes the claim (real flock) and records itself before the hand-off fails.
      const deadline = Date.now() + 4000
      while (!existsSync(pidFile) || !readFileSync(pidFile, 'utf8')) {
        if (Date.now() > deadline) throw new Error('child never recorded itself')
        Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10)
      }
      childPid = Number(readFileSync(pidFile, 'utf8'))
      // spawnJob's post-spawn settle (a withQueue that can throw QUEUE_LOCK_BUSY) used to run inside spawn().
      throw new Error('QUEUE_LOCK_BUSY (post-spawn settle)')
    }),
  )
  assert.match(
    readFileSync(`${f.lock}.holder`, 'utf8'),
    new RegExp(`^pid=${childPid}$`, 'm'),
    'the live child stays the recorded holder',
  )
  const live = await f.wait()
  assert.notEqual(live.r.detail, REPAIR_NO_LANDING_DETAIL, live.lines.join('\n'))
  stop.abort()
  await assert.rejects(exited, /aborted/)
})

test('clean twin: a hand-off whose spawn fails before any child exists restores the prior holder', async t => {
  const f = fixture(t, 'app-no-child', 'STATIC_COLLISION')
  const claim = acquireBrokerClaim('app-no-child', { env: f.env })
  assert.ok(claim)
  assert.throws(
    () =>
      claim.handOff(() => {
        throw new Error('spawn failed before the child existed')
      }),
    /before the child existed/,
  )
  assert.equal(readFileSync(`${f.lock}.holder`, 'utf8'), f.priorHolder)
  const { r, lines } = await f.wait()
  assert.equal(r.detail, REPAIR_NO_LANDING_DETAIL, lines.join('\n'))
})
