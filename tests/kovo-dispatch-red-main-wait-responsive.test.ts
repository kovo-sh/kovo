/**
 * The dispatcher stays responsive while a `--dag` node waits out a red main with NO main-red.lock: timers keep
 * firing while a re-merge is pending, an abort ends the wait at once, passes are spaced by the poll interval
 * (never back-to-back re-merges), and the `--target-branch` re-merge runs merge-stream.sh as an async child that
 * SIGTERM kills. Hermetic: injected clocks, plus a stub merge-stream.sh under a temp repo root (real process).
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { EventEmitter } from 'node:events'
import { existsSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { setTimeout as delay } from 'node:timers/promises'

type Fn = (...args: any[]) => any
const DAG_URL = new URL('../scripts/lib/kovo-dispatch-dag.mjs', import.meta.url).href
const dag = (await import(DAG_URL)) as Record<string, any>

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
const tmp = () => {
  const d = mkdtempSync(join(tmpdir(), 'red-main-wait-'))
  roots.push(d)
  return d
}
const blockedRow = () => ({ stream: 's', branch: 'agents/s', exit: 1, detail: 'blocked-red-main' })
const TIMED_OUT = Symbol('timed-out')
const within = <T>(p: Promise<T>, ms: number) =>
  Promise.race([p, delay(ms, TIMED_OUT, { ref: false })])

/** Polls `cond` on the event loop (the loop must be free for this to ever return). */
async function until(cond: () => boolean, ms: number) {
  const end = Date.now() + ms
  while (!cond() && Date.now() < end) await delay(5)
  return cond()
}

describe('red-main wait without main-red.lock stays responsive', () => {
  it('timers keep firing while the re-merge is pending, and an abort ends the wait at once', async () => {
    const lockFile = join(tmp(), 'main-red.lock') // never created: main red, no lock
    const ctl = new AbortController()
    let ticks = 0
    const ticker = setInterval(() => (ticks += 1), 5)
    const remerged: string[] = []
    try {
      const wait = dag.waitRedMainThenRemerge(blockedRow(), {
        lockFile,
        waitSec: 900,
        pollMs: 10,
        signal: ctl.signal,
        remerge: (b: string) => (remerged.push(b), new Promise(() => {})), // the gate never settles
      })
      assert.ok(await until(() => ticks >= 3, 1_000), 'timers fire while the re-merge is pending')
      ctl.abort()
      const out = await within(wait, 1_000)
      assert.notEqual(out, TIMED_OUT, 'abort must end the wait while the re-merge is still pending')
      assert.equal((out as any).detail, 'blocked-red-main')
      assert.deepEqual(remerged, ['agents/s'])
    } finally {
      clearInterval(ticker)
    }
  })

  it('a red verdict with no lock waits one poll interval between passes (no back-to-back re-merges)', async () => {
    const lockFile = join(tmp(), 'main-red.lock')
    let t = 0
    const events: string[] = []
    const out = await dag.waitRedMainThenRemerge(blockedRow(), {
      lockFile,
      waitSec: 1,
      pollMs: 100,
      now: () => (t += 1), // the clock advances on every read, so even a hot loop ends
      sleep: async (ms: number) => void (events.push(`sleep:${ms}`), (t += ms)),
      remerge: async () => (
        events.push('remerge'),
        { exit: 1, status: 'BLOCKED_RED_MAIN', line: 'merge-stream: BLOCKED_RED_MAIN' }
      ),
    })
    assert.equal(out.detail, 'blocked-red-main')
    const remerges = events.filter(e => e === 'remerge').length
    assert.ok(remerges >= 2 && remerges <= 11, `bounded by waitSec / pollMs, got ${remerges}`)
    events.forEach((e, i) => {
      if (e === 'remerge' && i > 0) assert.equal(events[i - 1], 'sleep:100', events.join(' '))
    })
  })

  it('--dag SIGTERM stops a pending async merge-stream re-merge promptly (real child, no lock)', async () => {
    const dir = tmp()
    const marker = join(dir, 'merge-started')
    mkdirSync(join(dir, 'scripts'))
    writeFileSync(join(dir, 'scripts', 'merge-stream.sh'), `echo up > '${marker}'\nexec sleep 30\n`)
    const env = { ...process.env, KOVO_TMPDIR: join(dir, 'kovo-tmp') }
    const nodes = dag.validateDag([
      {
        id: 'a',
        kind: 'job',
        job: { stream: 'a', mode: 'implement', model: 'opus' },
        dependsOn: [],
      },
    ])
    const executePlan = async () => ({
      exitCode: 1,
      rows: [{ stream: 'a', branch: 'agents/a', exit: 1, detail: 'blocked-red-main' }],
    })
    const signals = new EventEmitter()
    let stderr = ''
    const children: Array<{ pid?: number }> = []
    const remerge: Fn = (branch: string, { abort }: { abort: { children: Set<any> } }) => {
      const p = dag.runMergeStreamOffLoop(branch, { repoRoot: dir, env, say: () => {}, abort })
      children.push(...abort.children)
      return p
    }
    let ticks = 0
    const ticker = setInterval(() => (ticks += 1), 5)
    try {
      const run = dag.runDagDispatch(
        { dag: nodes, jobs: nodes.map((n: any) => n.job), autoMerge: true, redLockWaitSec: 900 },
        {
          planFor: () => ({ repoRoot: dir }),
          executePlan,
          poolOk: () => true,
          env,
          stdout: { write: () => true },
          stderr: { write: (c: string) => ((stderr += c), true) },
          redLockFile: join(dir, 'absent-red.lock'),
          redLockPollMs: 20,
          remerge,
          signalTarget: signals,
        },
      )
      assert.ok(await until(() => existsSync(marker), 3_000), `merge-stream started\n${stderr}`)
      const before = ticks
      assert.ok(await until(() => ticks >= before + 3, 1_000), 'event loop free during the gate')
      signals.emit('SIGTERM')
      const code = await within(run, 2_000)
      assert.notEqual(code, TIMED_OUT, `SIGTERM must end the red-main wait\n${stderr}`)
      assert.notEqual(code, 0)
      assert.match(stderr, /DAG_WAIT_RED_MAIN_ABORTED job=a/)
      const pid = children[0]?.pid
      assert.ok(pid, 'the re-merge child was registered for abort')
      const gone = () => {
        try {
          process.kill(-pid!, 0)
          return false
        } catch {
          return true
        }
      }
      assert.ok(await until(gone, 2_000), 'the merge-stream process group is killed')
    } finally {
      clearInterval(ticker)
    }
  })

  it('runMergeStreamOffLoop parses the finished child through the merge-stream outcome path', async () => {
    const dir = tmp()
    mkdirSync(join(dir, 'scripts'))
    writeFileSync(
      join(dir, 'scripts', 'merge-stream.sh'),
      'sleep 0.2\necho "merge-stream: MERGED $1"\n',
    )
    const abort = { aborted: false, children: new Set() }
    let ticks = 0
    const ticker = setInterval(() => (ticks += 1), 5)
    try {
      const env = { ...process.env, KOVO_TMPDIR: join(dir, 'kovo-tmp') }
      const pending = dag.runMergeStreamOffLoop('agents/x', {
        repoRoot: dir,
        env,
        say: () => {},
        abort,
      })
      assert.equal(abort.children.size, 1)
      const m = await within(pending, 3_000)
      assert.notEqual(m, TIMED_OUT)
      assert.equal((m as any).exit, 0)
      assert.equal((m as any).status, 'MERGED')
      assert.match((m as any).line, /^merge-stream: MERGED agents\/x/)
      assert.ok(ticks >= 3, `timers fired during the merge (${ticks})`)
      assert.equal(abort.children.size, 0)
    } finally {
      clearInterval(ticker)
    }
  })
})
