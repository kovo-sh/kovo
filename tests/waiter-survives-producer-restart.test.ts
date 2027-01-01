/**
 * A job waiting on `--after-branch` / `afterBranches` outlives a quick restart of the job it waits for: a producer's
 * failure drops the waiter only when it still holds after PRODUCER_RESTART_MS. In-process cases drive the real watch over
 * real ledger files and a real git repo with a hand-moved clock; the last ones spawn the real dispatcher.
 */
import assert from 'node:assert/strict'
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, test, type TestContext } from 'node:test'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'
import { PRODUCER_RESTART_MS } from '../scripts/lib/kovo-dispatch-producer-restart.mts'
import {
  failFastDispatchQueue,
  failFastQueueWaiter,
} from '../scripts/lib/kovo-dispatch-resume.mts'
import { makeFixtureRepo } from './helpers/git-fixture-template.ts'
import { hermeticHostEnv } from './helpers/hermetic-host-env.ts'
import { spawnAsync } from './helpers/spawn-async.ts'

const DISPATCH = join(import.meta.dirname, '..', 'scripts', 'kovo-dispatch.mjs')
const POLL_MS = 5
const FAILED_EXIT = 75
const PARK_ABORTED_EXIT = 76

const tick = () => new Promise(r => setTimeout(r, POLL_MS))
async function until(what: string, ok: () => boolean): Promise<void> {
  for (const end = Date.now() + 20_000; !ok(); await tick())
    if (Date.now() > end) assert.fail(`timed out: ${what}`)
}

function host(t: TestContext) {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-restart-')))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const repo = join(root, 'repo')
  mkdirSync(repo)
  makeFixtureRepo('initial-commit', { repo })
  const env = hermeticHostEnv(join(root, 'host'))
  const jobs = join(env.KOVO_STATE_DIR!, 'dispatch-jobs')
  mkdirSync(jobs, { recursive: true })
  const me = bootIdentity(process.pid)
  let runs = 0
  /** Ledger one more run of `stream`: alive under this process, or ended (its pid now has another start time). */
  const ledger = (stream: string, run: 'running' | 'failed') => {
    runs += 1
    const at = new Date(Date.now() + runs).toISOString()
    const record = {
      ...{ schema: 'kovo.dispatch-job/v1', stream, branch: `agents/${stream}`, pid: process.pid },
      ...{ owner: run === 'running' ? me : { ...me, pidStart: 'ended' }, worktreePath: repo },
      ...{ session: null, node: null, startedAt: at, updatedAt: at },
      state: run === 'running' ? { kind: 'running' } : { kind: 'failed', reason: 'exit 1' },
    }
    writeFileSync(join(jobs, `${stream}.json`), JSON.stringify(record))
  }
  const garble = (stream: string) => writeFileSync(join(jobs, `${stream}.json`), '{')
  const lines: string[] = []
  const dropped: [string | null, string][] = []
  const clock = { ms: 0, reads: 0 }
  const deps = {
    env,
    repoDir: repo,
    stateDir: join(root, 'dag-runs'),
    say: (l: string) => void lines.push(l),
    pollMs: POLL_MS,
    now: () => ((clock.reads += 1), clock.ms),
    onDropped: (id: string | null, branch: string) => void dropped.push([id, branch]),
    failedExit: FAILED_EXIT,
  }
  const count = (marker: string) => lines.filter(l => l.includes(` ${marker} `)).length
  /** Two more rounds of judging a held failure. */
  const rejudged = async () => {
    const from = clock.reads
    await until('judged again', () => clock.reads >= from + 6)
  }
  return { root, repo, env, ledger, garble, lines, dropped, clock, deps, count, rejudged }
}

/** A park that ends when released (0) or aborted. */
function park() {
  const p = { started: 0, release: () => {}, run: async (_: AbortSignal) => 0 }
  p.run = signal => {
    p.started += 1
    return new Promise(r => {
      p.release = () => r(0)
      if (signal.aborted) r(PARK_ABORTED_EXIT)
      signal.addEventListener('abort', () => r(PARK_ABORTED_EXIT), { once: true })
    })
  }
  return p
}

const HELD = 'AFTER_BRANCH_PRODUCER_RESTART_WAIT'
const BACK = 'AFTER_BRANCH_PRODUCER_BACK'
const FAILED = 'AFTER_BRANCH_PRODUCER_FAILED'

describe('a producer failed while its waiter parks', () => {
  test('it runs again in time: the wait goes on and settles normally', async t => {
    const h = host(t)
    const p = park()
    h.ledger('a', 'running')
    const exit = failFastDispatchQueue(['agents/a'], h.deps, p.run)
    await until('parked', () => p.started === 1)
    h.ledger('a', 'failed')
    await until('held', () => h.count(HELD) === 1)
    h.clock.ms = PRODUCER_RESTART_MS - 1
    await h.rejudged()
    h.ledger('a', 'running')
    await until('back', () => h.count(BACK) === 1)
    h.clock.ms = PRODUCER_RESTART_MS * 3
    for (let i = 0; i < 5; i += 1) await tick()
    p.release()
    assert.equal(await exit, 0)
    assert.deepEqual([h.count(HELD), h.count(BACK), h.count(FAILED)], [1, 1, 0])
    assert.deepEqual(h.dropped, [])
  })

  test('no restart: dropped once, with the exit code of the park', async t => {
    const h = host(t)
    const p = park()
    h.ledger('a', 'running')
    const exit = failFastDispatchQueue(['agents/a'], h.deps, p.run)
    await until('parked', () => p.started === 1)
    h.ledger('a', 'failed')
    await until('held', () => h.count(HELD) === 1)
    await h.rejudged()
    assert.equal(h.count(FAILED), 0, 'not before the time is up')
    h.clock.ms = PRODUCER_RESTART_MS
    assert.equal(await exit, PARK_ABORTED_EXIT)
    assert.deepEqual([h.count(HELD), h.count(BACK), h.count(FAILED)], [1, 0, 1])
    assert.deepEqual(h.dropped, [[null, 'agents/a']])
  })

  test('two producers, one runs again, one stays failed: dropped for the failed one', async t => {
    const h = host(t)
    const p = park()
    h.ledger('a', 'running')
    h.ledger('b', 'running')
    const wait = failFastQueueWaiter(async (_, at) => {
      await p.run(at.signal)
      return { ok: false, reason: 'aborted', waitedSec: 0, pending: '' }
    }, h.deps)
    const r = wait(['agents/a', 'agents/b'], { id: 'n', signal: new AbortController().signal })
    await until('parked', () => p.started === 1)
    h.ledger('a', 'failed')
    h.ledger('b', 'failed')
    await until('both held', () => h.count(HELD) === 2)
    h.ledger('a', 'running')
    await until('a is back', () => h.count(BACK) === 1)
    h.clock.ms = PRODUCER_RESTART_MS
    const q = await r
    assert.ok(!q.ok)
    assert.deepEqual([q.reason, q.pending], ['producer-failed', 'branch:agents/b(producer-failed)'])
    assert.deepEqual(h.dropped, [['n', 'agents/b']])
  })

  test('a restarted run that fails too gets its own time', async t => {
    const h = host(t)
    const p = park()
    h.ledger('a', 'running')
    const exit = failFastDispatchQueue(['agents/a'], h.deps, p.run)
    await until('parked', () => p.started === 1)
    h.ledger('a', 'failed')
    await until('held', () => h.count(HELD) === 1)
    h.clock.ms = PRODUCER_RESTART_MS - 1
    h.ledger('a', 'failed') // another run, over between two polls
    await until('held again', () => h.count(HELD) === 2)
    h.clock.ms = PRODUCER_RESTART_MS
    await h.rejudged()
    assert.equal(h.count(FAILED), 0)
    h.clock.ms = 2 * PRODUCER_RESTART_MS
    assert.equal(await exit, PARK_ABORTED_EXIT)
    assert.equal(h.count(FAILED), 1)
  })

  test('a check that cannot read the ledger is no recovery', async t => {
    const h = host(t)
    const p = park()
    h.ledger('a', 'running')
    const exit = failFastDispatchQueue(['agents/a'], h.deps, p.run)
    await until('parked', () => p.started === 1)
    h.garble('a')
    for (let i = 0; i < 5; i += 1) await tick()
    assert.equal(h.count(HELD), 0, 'and no failure either')
    h.ledger('a', 'failed')
    await until('held', () => h.count(HELD) === 1)
    h.garble('a')
    await h.rejudged()
    h.clock.ms = PRODUCER_RESTART_MS
    assert.equal(await exit, PARK_ABORTED_EXIT)
    assert.deepEqual([h.count(BACK), h.count(FAILED)], [0, 1])
  })
})

describe('a producer that failed before the wait starts', () => {
  test('it runs again in time: the wait starts', async t => {
    const h = host(t)
    const p = park()
    h.ledger('a', 'failed')
    const exit = failFastDispatchQueue(['agents/a'], h.deps, p.run)
    await until('held', () => h.count(HELD) === 1)
    await h.rejudged()
    assert.equal(p.started, 0, 'a held failure does not park')
    h.ledger('a', 'running')
    await until('parked', () => p.started === 1)
    p.release()
    assert.equal(await exit, 0)
    assert.deepEqual([h.count(HELD), h.count(BACK), h.count(FAILED)], [1, 1, 0])
  })

  test('no restart: never parks, exits with failedExit', async t => {
    const h = host(t)
    const p = park()
    h.ledger('a', 'failed')
    const exit = failFastDispatchQueue(['agents/a'], h.deps, p.run)
    await until('held', () => h.count(HELD) === 1)
    h.clock.ms = PRODUCER_RESTART_MS
    assert.equal(await exit, FAILED_EXIT)
    assert.equal(p.started, 0)
    assert.equal(h.count(FAILED), 1)
    assert.deepEqual(h.dropped, [[null, 'agents/a']])
  })
})

describe('an abort while a failed producer has its time', () => {
  for (const parked of [false, true])
    test(parked ? 'while it parks' : 'before the wait starts', async t => {
      const h = host(t)
      const p = park()
      h.ledger('a', parked ? 'running' : 'failed')
      const ctl = new AbortController()
      // Before the wait, only the abort can end the sleep: the poll is an hour away and the clock stands still.
      const deps = parked ? h.deps : { ...h.deps, pollMs: 3_600_000 }
      const wait = failFastQueueWaiter(async (_, at) => {
        await p.run(at.signal)
        return { ok: false, reason: 'aborted', waitedSec: 0, pending: 'x' }
      }, deps)
      const r = wait(['agents/a'], { id: 'n', signal: ctl.signal })
      if (parked) {
        await until('parked', () => p.started === 1)
        h.ledger('a', 'failed')
      }
      await until('held', () => h.count(HELD) === 1)
      ctl.abort()
      assert.deepEqual(await r, { ok: false, reason: 'aborted', waitedSec: 0, pending: 'x' })
      assert.equal(h.count(FAILED), 0)
      assert.deepEqual(h.dropped, [])
    })
})

describe('the real dispatcher names the jobs it dropped last', { concurrency: true }, () => {
  async function dispatch(t: TestContext, args: (root: string) => string[]) {
    const h = host(t)
    h.ledger('up', 'failed')
    mkdirSync(join(h.repo, 'scripts'))
    writeFileSync(join(h.repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
    writeFileSync(join(h.root, 'brief.md'), 'Map the module graph and report the seams.\n')
    // The injected clock of a real process: its monotonic time runs 1000 times as fast.
    const fast = join(h.root, 'fast-clock.mjs')
    writeFileSync(
      fast,
      'const now = performance.now.bind(performance)\nperformance.now = () => now() * 1000\n',
    )
    const argv = ['--import', fast, DISPATCH, ...args(h.root)]
    const r = await spawnAsync(
      t,
      process.execPath,
      [...argv, '--pool', 'local', '--queue-poll-ms', '20', '--verbose'],
      { cwd: h.repo, env: h.env, signal: t.signal },
    )
    const out = `${r.stdout}\n${r.stderr}`
    assert.equal(r.status, FAILED_EXIT, out)
    assert.match(out, new RegExp(HELD))
    return r.stderr.trimEnd().split('\n').at(-1)
  }

  test('a dispatch-wide --after-branch', async t => {
    const last = await dispatch(t, root => [
      ...['--stream', 'feat-q', '--prompt-file', join(root, 'brief.md')],
      ...['--after-branch', 'agents/up'],
    ])
    assert.equal(
      last,
      '[kovo-dispatch] AFTER_BRANCH_DROPPED jobs=1: feat-q (waited for agents/up)',
    )
  })

  test('a DAG node with afterBranches', async t => {
    const last = await dispatch(t, root => {
      const dag = join(root, 'dag.json')
      const nodes = [
        { id: 'gate-c', cmd: 'true', afterBranches: ['agents/up'] },
        { id: 'free', cmd: 'true' },
      ]
      writeFileSync(dag, JSON.stringify(nodes))
      return ['--dag', dag]
    })
    assert.equal(
      last,
      '[kovo-dispatch] AFTER_BRANCH_DROPPED jobs=1: gate-c (waited for agents/up)',
    )
  })
})
