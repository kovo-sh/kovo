/**
 * Waiting post-job placements ask the pool one at a time (real waiter processes, a stub scheduler on disk; the 20 idle
 * ones go by a clock that the test moves):
 *  - 20 idle waiters run no pick; a release runs exactly ONE, whose refusal answers all of them;
 *  - a freed slot goes to the critical, then oldest waiter, and a SIGKILLed head is passed over;
 *  - a release journaled while a pick runs is probed again, never lost.
 * Plus the two in-process waits beside it: run-batch's release wait and the merge lock poll.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  appendFileSync,
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { after, describe, it, type TestContext } from 'node:test'
import { onReleaseOrAfter, poolReleaseMark, recheckMs } from '../scripts/lib/pool-release-wait.mts'
import { POST_JOB_KIND } from '../scripts/lib/post-job-placement.mts'
import { RELEASE_CHECK_MS } from '../scripts/lib/post-job-release-wake.mts'
import { startForTest } from './helpers/spawn-async.ts'

const REPO_ROOT = join(import.meta.dirname, '..')
const LIB = join(REPO_ROOT, 'scripts', 'lib')
const root = mkdtempSync(join(tmpdir(), 'kovo-idle-pool-'))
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
const RELEASE = `${JSON.stringify({ v: 1, ts: 1, type: 'release', node: 'kovo-worker-1' })}\n`

/**
 * The stub scheduler: every `pick` is logged as `<waiter>`, lasts while the file `slow` exists, and takes the free slot (the
 * `slot` file; `mv` is the atomic claim), or answers `pool_saturated`.
 */
const STUB = `#!/bin/sh
cd "$1" || exit 1
[ "$3" = pick ] || { echo '{}'; exit 0; }
who=$2
won=
mv slot "taken.$who" 2>/dev/null && won=kovo-worker-1
echo "$who" >> picks.log
while [ -e slow ]; do sleep 0.02; done
if [ -n "$won" ]; then echo '{"action":"place","node":"'"$won"'","leaseId":"L1"}'
else echo '{"action":"wait","reason":"pool_saturated"}'; fi
`

function pool(t: TestContext, name: string) {
  const dir = join(root, name)
  mkdirSync(join(dir, 'state'), { recursive: true })
  const stub = join(dir, 'scheduler.sh')
  writeFileSync(stub, STUB)
  chmodSync(stub, 0o755)
  const events = join(dir, 'state', 'pool-events.jsonl')
  writeFileSync(events, '')
  writeFileSync(join(dir, 'picks.log'), '')
  const nodes = { nodes: [{ name: 'local', disabled: true }, 'kovo-worker-1', 'kovo-worker-2'] }
  writeFileSync(join(dir, 'state', 'compute-pool.json'), JSON.stringify(nodes))
  const waiter = join(dir, 'waiter.mts')
  writeFileSync(
    waiter,
    `import { spawnSync } from 'node:child_process'
import { appendFileSync, readFileSync } from 'node:fs'
const [stub, dir, name, clockFile] = process.argv.slice(2)
const { wallClock, withPostJobPlacement } = await import(${JSON.stringify(join(LIB, 'post-job-placement.mts'))})
const repoRoot = ${JSON.stringify(REPO_ROOT)}
const run = (cmd, args) => {
  if (cmd === 'git') return { status: 0, stdout: '0'.repeat(40), stderr: '' }
  return spawnSync(stub, [dir, name, args[1]], { encoding: 'utf8' })
}
const job = { stream: name, branch: 'agents/x', localWorktree: repoRoot }
const say = line => process.stdout.write(line + '\\n')
const byHand = {
  ...wallClock,
  now: () => Number(readFileSync(clockFile, 'utf8')),
  sleep: () => (appendFileSync(clockFile + '.' + name, '.'), wallClock.sleep(20)),
}
const clock = clockFile ? byHand : wallClock
const deps = { repoRoot, env: process.env, say, spawnSync: run, clock }
withPostJobPlacement(job, '${POST_JOB_KIND.preEnqueue}', deps, p => say('RAN ' + p.where))
`,
  )
  const start = (who: string, lane = 'normal', clock: readonly string[] = []) => {
    const env = {
      HOME: dir,
      // Bytecode only: every waiter otherwise compiles the same modules from source, most of this file's CPU.
      NODE_COMPILE_CACHE: process.env.NODE_COMPILE_CACHE || join(root, 'compile-cache'),
      PATH: process.env.PATH,
      KOVO_STATE_DIR: join(dir, 'state'),
      KOVO_JOB_PRIORITY: lane,
    }
    const run = startForTest(t, process.execPath, [waiter, stub, dir, who, ...clock], {
      cwd: dir,
      env,
    })
    return {
      ...run,
      who,
      waiting: () => run.output().includes('POST_JOB_PLACEMENT_WAIT'),
      answers: () => run.output().split('PLACE_WAKE').length - 1,
      placed: () => run.output().includes('RAN remote'),
    }
  }
  const waitingInOrder = async (...specs: (readonly [string, string])[]) => {
    const out = []
    for (const [who, lane] of specs) {
      const w = start(who, lane)
      await until(`${who} waits`, 20_000, w.waiting)
      out.push(w)
    }
    return out
  }
  const picks = () => readFileSync(join(dir, 'picks.log'), 'utf8').split('\n').filter(Boolean)
  return {
    dir,
    start,
    waitingInOrder,
    picks,
    release: () => appendFileSync(events, RELEASE),
    freeSlot: () => writeFileSync(join(dir, 'slot'), ''),
  }
}

describe('idle post-job placements', () => {
  it('20 waiters: no pick while idle, exactly one per release, and all of them get its answer', async t => {
    const p = pool(t, 'idle')
    const clock = join(p.dir, 'clock')
    writeFileSync(clock, '0')
    const waiters = Array.from({ length: 20 }, (_, i) => p.start(`w${i}`, 'normal', [clock]))
    await until('20 waiting', 60_000, () => waiters.every(w => w.waiting()))
    const looks = (who: string) => statSync(`${clock}.${who}`, { throwIfNoEntry: false })?.size ?? 0
    /** Every waiter has looked at the journal twice from now on, so at least once with all that happened before. */
    const allLookedAgain = async () => {
      const before = waiters.map(w => looks(w.who))
      await until('every waiter looks', 60_000, () =>
        waiters.every((w, i) => looks(w.who) >= before[i]! + 2),
      )
    }
    await allLookedAgain()
    const picked = p.picks().length
    const answered = waiters.map(w => w.answers())
    writeFileSync(clock, '2000')
    await allLookedAgain()
    assert.equal(p.picks().length, picked, 'idle: no pick')
    p.release()
    await until('every waiter has the answer', 5_000, () =>
      waiters.every((w, i) => w.answers() > answered[i]!),
    )
    await allLookedAgain()
    assert.equal(p.picks().length, picked + 1, 'one release, one probe')
  })

  it('a freed slot goes to the critical, then oldest waiter; a killed head is passed over', async t => {
    const p = pool(t, 'order')
    const [old, crit, crit2] = await p.waitingInOrder(
      ['old-normal', 'normal'],
      ['critical-1', 'critical'],
      ['critical-2', 'critical'],
    )
    const free = async (to: { who: string; placed: () => boolean }) => {
      p.freeSlot()
      p.release()
      const ms = await until(`${to.who} placed`, 10_000, to.placed)
      assert.ok(ms < 2_000, `${to.who} placed after ${ms} ms`)
      assert.ok(existsSync(join(p.dir, `taken.${to.who}`)))
    }
    await free(crit!)
    assert.ok(!crit2!.placed() && !old!.placed())
    const gone = new Promise(r => crit2!.child.once('exit', r))
    crit2!.child.kill('SIGKILL')
    await gone
    await free(old!)
  })

  it('a release that lands during a pick is probed again', async t => {
    const p = pool(t, 'during')
    const [first, second] = await p.waitingInOrder(['first', 'normal'], ['second', 'normal'])
    writeFileSync(join(p.dir, 'slow'), '')
    const before = p.picks().length
    p.release()
    await until('the pick started', 5_000, () => p.picks().length > before)
    p.freeSlot() // the running pick has already looked: only the next one can take it
    p.release()
    rmSync(join(p.dir, 'slow'))
    await until('placed', 6_000, first!.placed)
    assert.ok(!second!.placed())
  })
})

describe('run-batch release wait', () => {
  const at = (name: string) => {
    const path = join(root, name)
    writeFileSync(path, '')
    return { path, mark: poolReleaseMark({ KOVO_POOL_EVENTS_PATH: path }) }
  }
  it('fires once on a release since the mark, else on its timed re-check; a cancelled one never', t => {
    t.mock.timers.enable({ apis: ['setTimeout', 'setInterval'] })
    const { path, mark } = at('batch.jsonl')
    const woke: string[] = []
    onReleaseOrAfter(mark, 60_000, () => woke.push('release'))
    const cancel = onReleaseOrAfter(mark, 60_000, () => woke.push('cancelled'))
    onReleaseOrAfter(mark, 50, () => woke.push('timed'))
    cancel()
    t.mock.timers.tick(50)
    assert.deepEqual(woke, ['timed'])
    appendFileSync(path, RELEASE + RELEASE)
    t.mock.timers.tick(RELEASE_CHECK_MS)
    assert.deepEqual(woke, ['timed', 'release'])
    t.mock.timers.tick(60_000)
    assert.deepEqual(woke, ['timed', 'release'])
  })
  it('only a wait that a release ends slows its re-check down', () => {
    const { mark } = at('recheck.jsonl')
    assert.ok(recheckMs(mark, 5_000, true) > 5_000)
    assert.equal(recheckMs(mark, 5_000, false), 5_000)
    assert.equal(recheckMs({ path: null, offset: 0 }, 5_000, true), 5_000, 'no journal, no wake')
  })
})

describe('merge lock poll', () => {
  it('a held lock is polled without a flock child, and taken once it is free', async () => {
    const bin = join(root, 'lock-bin')
    const log = join(root, 'flock.log')
    const lock = join(root, 'merge.lock')
    mkdirSync(bin)
    writeFileSync(log, '')
    const real = spawnSync('sh', ['-c', 'command -v flock'], { encoding: 'utf8' }).stdout.trim()
    writeFileSync(join(bin, 'flock'), `#!/bin/sh\necho x >> '${log}'\nexec '${real}' "$@"\n`)
    chmodSync(join(bin, 'flock'), 0o755)
    const { withMergeLock } = (await import(
      new URL('../scripts/lib/kovo-dispatch-merge-lock.mjs', import.meta.url).href
    )) as {
      withMergeLock(d: string, fn: () => unknown, o?: object): Promise<unknown>
    }
    const flocks = () => readFileSync(log, 'utf8').length / 2
    const path = process.env.PATH
    process.env.PATH = `${bin}:${path ?? ''}`
    try {
      let free = () => {}
      const held = withMergeLock(lock, () => new Promise<void>(r => (free = r)))
      await until('held', 5_000, () => existsSync(join(lock, 'owner.json')))
      let polls = 0
      const sleepFn = async () => {
        polls++
        await sleep(0)
      }
      const waiter = withMergeLock(lock, () => 'mine', { pollMs: 10, sleep: sleepFn })
      await until('20 polls', 5_000, () => polls >= 20)
      assert.equal(flocks(), 2, 'one to take it, one first try; none per poll')
      free()
      await held
      assert.equal(await waiter, 'mine')
    } finally {
      process.env.PATH = path
    }
  })
})
