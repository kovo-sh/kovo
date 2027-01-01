/**
 * A recheck of waiting branches survives a restart of the merge train's daemon (merge-train-recheck-pass.mts). The real
 * `merge-train-queued-recheck.mts` runs over a real git repo and queue file. The "daemon" is a real process that starts
 * the recheck; its whole process group is then killed, as systemd kills the unit's control group. A `git` on PATH holds
 * the recheck at a chosen git call until the test lets it go on, so the kill always lands in the middle.
 *   - the recheck finishes and writes its verdict; the next daemon logs its output and runs the one pass still due;
 *   - the next daemon starts no second check for a ticket whose re-check still runs, nor after it found no verdict;
 *   - a re-check that died is noticed, and its ticket checked again;
 *   - the recheck runs in a systemd scope when the host has one, and as a plain child when not.
 */
import assert from 'node:assert/strict'
import { execFileSync } from 'node:child_process'
import { once } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test, type TestContext } from 'node:test'
import { setTimeout as delay } from 'node:timers/promises'
import { ownerAlive } from '../scripts/lib/boot-safe-lock.mts'
import { recheckPendingHold } from '../scripts/lib/merge-train-batch-size.mts'
import { createPostLandingRecheck } from '../scripts/lib/merge-train-standing-consumer.mts'
import type { ScopeProbe } from '../scripts/lib/post-merge-review-spawn.mts'
import { startForTest } from './helpers/spawn-async.ts'

const CONSUMER = new URL('../scripts/lib/merge-train-standing-consumer.mts', import.meta.url).href
const store = await import(
  new URL('../scripts/lib/merge-train-queue-store.mts', import.meta.url).href
)

type Fact = { kind: string; pid?: number }
type Entry = { branch: string; sha: string; state: string; status?: string; preEnqueue?: Fact }
type Pass = 'all' | 'unverified'

const BRANCH = 'agents/app-a'
/** No commit of the repo: its real pre-enqueue check reaches no verdict, without a host or the network. */
const UNKNOWN_SHA = 'e'.repeat(40)

/** A repo whose `agents/app-a` conflicts with main, a queue file, and a `git` that waits at a call naming `holdAt`. */
function rig(t: TestContext) {
  const root = mkdtempSync(join(tmpdir(), 'kovo-recheck-restart-'))
  const [repo, state, bin] = ['repo', 'state', 'bin'].map(d => join(root, d)) as [
    string,
    string,
    string,
  ]
  for (const d of [repo, state, bin]) mkdirSync(d)
  const release = join(root, 'release')
  const pids: number[] = []
  const realGit = execFileSync('sh', ['-c', 'command -v git'], { encoding: 'utf8' }).trim()
  const set: Record<string, string> = {
    KOVO_STATE_DIR: state,
    KOVO_GATE_STATE_DIR: state,
    KOVO_TMPDIR: join(root, 'tmp'),
    KOVO_POOL_LEASES_PATH: join(root, 'pool-leases.json'),
    PATH: `${bin}:${process.env.PATH}`,
  }
  const saved = Object.keys(set).map(k => [k, process.env[k]] as const)
  Object.assign(process.env, set)
  t.after(async () => {
    writeFileSync(release, '')
    for (const pid of pids) while (ownerAlive(pid, null)) await delay(10)
    for (const [k, v] of saved)
      if (v === undefined) delete process.env[k]
      else process.env[k] = v
    rmSync(root, { recursive: true, force: true })
  })
  const env = {
    ...Object.fromEntries(Object.entries(process.env).filter(([k]) => !/^GIT_/.test(k))),
    GIT_CONFIG_GLOBAL: '/dev/null',
    GIT_CONFIG_NOSYSTEM: '1',
    GIT_AUTHOR_NAME: 't',
    GIT_AUTHOR_EMAIL: 't@t',
    GIT_COMMITTER_NAME: 't',
    GIT_COMMITTER_EMAIL: 't@t',
  }
  const git = (...args: string[]) =>
    execFileSync(realGit, args, { cwd: repo, env, encoding: 'utf8' }).trim()
  const commit = (content: string) => {
    writeFileSync(join(repo, 'a.txt'), `${content}\n`)
    git('add', 'a.txt')
    git('commit', '-q', '-m', content)
    return git('rev-parse', 'HEAD')
  }
  git('init', '-q', '-b', 'main')
  commit('base')
  git('checkout', '-q', '-b', BRANCH)
  const sha = commit('branch side')
  git('checkout', '-q', 'main')
  commit('main side')

  const file = join(state, 'merge-train-queue.json')
  const entries = (): Entry[] => store.readQueue(file).entries
  const script = (name: string, body: string) => {
    writeFileSync(join(bin, name), `#!/bin/sh\n${body}\n`)
    chmodSync(join(bin, name), 0o755)
  }
  const record = (pass: Pass) => join(state, `queued-recheck-${pass}.json`)
  const consumer = (lines: string[], scopeProbe?: ScopeProbe) =>
    createPostLandingRecheck(
      { repo, base: 'main', file, log: l => void lines.push(l) },
      scopeProbe ? { scopeProbe } : {},
    )
  return {
    ...{ root, bin, release, file, entries, script, record, consumer },
    ticket: () => entries().find(e => e.branch === BRANCH)!,
    enqueue: (kind: 'conflicting' | 'unverified') => {
      const head = kind === 'conflicting' ? sha : UNKNOWN_SHA
      store.enqueueBranch({ branch: BRANCH, sha: head, nonKernel: true }, { file })
      if (kind === 'unverified')
        store.withQueue(file, (q: { entries: Entry[] }) => {
          q.entries[0]!.preEnqueue = { kind: 'unverified', diagnostic: 'no host' } as Fact
        })
    },
    holdAt: (word: string) =>
      script(
        'git',
        `case "$*" in *${word}*) echo x >>'${root}/held'; while [ ! -e '${release}' ]; do sleep 0.05; done;; esac\n` +
          `exec '${realGit}' "$@"`,
      ),
    held: () => existsSync(join(root, 'held')),
    /** A daemon process that runs `calls` on its recheck, killed with its whole group once `ready`. Returns the recheck's pid. */
    async killedDaemon(pass: Pass, calls: string, ready: () => boolean): Promise<number> {
      const code =
        `import { readFileSync } from 'node:fs'\n` +
        `import { createPostLandingRecheck } from ${JSON.stringify(CONSUMER)}\n` +
        `const file = ${JSON.stringify(file)}\n` +
        `const r = createPostLandingRecheck({ repo: ${JSON.stringify(repo)}, base: 'main', file, log: () => {} })\n` +
        `${calls}\nsetInterval(() => {}, 1000)\n`
      const argv = ['--input-type=module', '-e', code]
      const { child, output } = startForTest(t, process.execPath, argv, {
        cwd: repo,
        env: process.env,
      })
      const exited = once(child, 'exit')
      await until(ready, () => `the recheck never got to its hold:\n${output()}`, t)
      process.kill(-child.pid!, 'SIGKILL')
      await exited
      assert.ok(existsSync(record(pass)), 'the running pass is on record')
      const { pid } = JSON.parse(readFileSync(record(pass), 'utf8')) as { pid: number }
      pids.push(pid)
      return pid
    },
  }
}

async function until(ready: () => boolean, why: () => string, t: TestContext): Promise<void> {
  while (!ready()) {
    if (t.signal.aborted) assert.fail(why())
    await delay(10)
  }
}

const summaries = (lines: readonly string[]) => lines.filter(l => l.startsWith('queued-recheck: '))
const ON_QUEUE = `r.onQueue(JSON.parse(readFileSync(file, 'utf8')).entries)`

test('the daemon goes away during a pass: the verdict is written, its output logged, the due pass run once', async t => {
  const f = rig(t)
  f.enqueue('conflicting')
  f.holdAt('merge-tree')
  // The second landing falls into the first one's pass: one more pass is due when the daemon dies.
  const landings = 'r.afterCycle({ landings: 1 }); r.afterCycle({ landings: 1 })'
  const pid = await f.killedDaemon('all', landings, f.held)
  assert.ok(ownerAlive(pid, null), 'the recheck outlives the daemon')
  const lines: string[] = []
  const next = f.consumer(lines)
  assert.match(lines.join('\n'), new RegExp(`^QUEUED_RECHECK_ADOPTED pass=all pid=${pid} `))
  next.afterCycle({ landings: 1 }) // one more pass is due already
  assert.equal(f.ticket().state, 'queued')
  writeFileSync(f.release, '')
  await until(
    () => summaries(lines).length === 2,
    () => lines.join('\n'),
    t,
  )
  await until(
    () => !existsSync(f.record('all')),
    () => 'a third pass runs',
    t,
  )
  const out = lines.join('\n')
  assert.match(out, /^QUEUED_RECHECK FAILED branch=agents\/app-a .*settled=CONFLICT_DEFERRED/m)
  assert.equal(f.ticket().state, 'failed', out)
  assert.equal(f.ticket().status, 'CONFLICT_DEFERRED', out)
  assert.match(summaries(lines)[0]!, / queued=1 /)
  assert.match(summaries(lines)[1]!, / queued=0 /)
  assert.doesNotMatch(out, /QUEUED_RECHECK_FAILED/)
})

test('a pass that ended while no daemon ran: the next daemon logs its output', async t => {
  const f = rig(t)
  f.enqueue('conflicting')
  f.holdAt('merge-tree')
  const pid = await f.killedDaemon('all', 'r.afterCycle({ landings: 1 })', f.held)
  writeFileSync(f.release, '')
  await until(
    () => !ownerAlive(pid, null),
    () => 'the recheck never ended',
    t,
  )
  assert.equal(f.ticket().status, 'CONFLICT_DEFERRED', 'the verdict counts with no daemon at all')
  const lines: string[] = []
  f.consumer(lines)
  assert.equal(summaries(lines).length, 1, lines.join('\n'))
  assert.ok(!existsSync(f.record('all')), 'taken over once')
})

test('a new daemon starts no second check for a ticket whose re-check still runs', async t => {
  const f = rig(t)
  f.enqueue('unverified')
  f.holdAt(UNKNOWN_SHA)
  const pid = await f.killedDaemon('unverified', ON_QUEUE, f.held)
  assert.deepEqual(
    [f.ticket().preEnqueue!.kind, f.ticket().preEnqueue!.pid],
    ['recheck_pending', pid],
  )
  const lines: string[] = []
  const next = f.consumer(lines)
  next.onQueue(f.entries())
  writeFileSync(f.release, '')
  await until(
    () => summaries(lines).length === 1,
    () => lines.join('\n'),
    t,
  )
  assert.match(lines.join('\n'), /^PRE_ENQUEUE_RECHECK still_unverified branch=agents\/app-a /m)
  assert.equal(f.ticket().preEnqueue!.kind, 'unverified')
  next.onQueue(f.entries()) // a start would put its record there before it returns
  assert.ok(!existsSync(f.record('unverified')), lines.join('\n'))
})

test('a re-check that died after the restart is noticed and its ticket checked again', async t => {
  const f = rig(t)
  f.enqueue('unverified')
  f.holdAt(UNKNOWN_SHA)
  const pid = await f.killedDaemon('unverified', ON_QUEUE, f.held)
  const lines: string[] = []
  const next = f.consumer(lines)
  next.onQueue(f.entries())
  process.kill(-pid, 'SIGKILL') // the recheck and the git it waits for
  const died = () => lines.some(l => l.startsWith('QUEUED_RECHECK_FAILED fault=no_verdict '))
  await until(died, () => lines.join('\n'), t)
  // The next claim gives the dead owner's ticket back, as before.
  store.withQueue(f.file, (q: { entries: Entry[] }) => {
    const hold = recheckPendingHold(q.entries, (p, owner) => ownerAlive(p, owner))
    assert.match(hold.lines.join('\n'), new RegExp(`re-check owner pid=${pid} gone`))
  })
  writeFileSync(f.release, '')
  next.onQueue(f.entries())
  await until(
    () => summaries(lines).length === 1,
    () => lines.join('\n'),
    t,
  )
  assert.match(summaries(lines)[0]!, /unverified_rechecked=1$/)
})

for (const host of ['scoped', 'plain'] as const)
  test(`the recheck runs ${host === 'scoped' ? 'in its own systemd scope when there is one' : 'as a plain child without systemd'}`, async t => {
    const f = rig(t)
    f.enqueue('conflicting')
    const argv = join(f.root, 'systemd-run.argv')
    // Like `systemd-run --scope`, it becomes the command.
    f.script(
      'systemd-run',
      `echo "$*" >'${argv}'\nwhile [ "$1" != "--" ]; do shift; done\nshift\nexec "$@"`,
    )
    const lines: string[] = []
    const next = f.consumer(lines, {
      env: { KOVO_WORKER_MEM_CAP: '1' },
      run: () => ({ status: host === 'scoped' ? 0 : 1, stdout: '', stderr: '' }),
      platform: 'linux',
    })
    next.afterCycle({ landings: 1 })
    await until(
      () => summaries(lines).length === 1,
      () => lines.join('\n'),
      t,
    )
    assert.equal(f.ticket().status, 'CONFLICT_DEFERRED', lines.join('\n'))
    assert.equal(existsSync(argv), host === 'scoped')
    if (host === 'scoped')
      assert.match(readFileSync(argv, 'utf8'), /--user --scope .*--unit=kovo-queued-recheck-all-/)
    const unscoped = lines.filter(l => l.startsWith('QUEUED_RECHECK_UNSCOPED id=all '))
    assert.equal(unscoped.length, host === 'scoped' ? 0 : 1, lines.join('\n'))
  })
