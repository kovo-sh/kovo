/**
 * The deliverable check (host-deliverable-gate.mts, job-done heavy kind `deliverableExitCmd`) waits out a saturated
 * pool through the ONE job-done heavy placer (job-done-offload.mts + post-job-capacity-wait.mts) instead of folding a
 * `pick: pool_saturated` miss straight into DELIVERABLE_CHECK_FAILED:
 *  (a) pool_saturated or priority_yield, then a place: the check runs remotely and its exit is the verdict (pass and fail twins);
 *  (b) a non-capacity unplaced reason fails closed at once (one pick, no wait);
 *  (c) a pool full for longer than the deliverable budget is still waited out: the budget bounds the run, not the wait.
 *  (d) the wait ends at the next released lease, and commands that ask for the same thing wait in one line.
 *
 * Real git fixture + real scratch worktree; the pool scheduler and the wait clock are injected (no ssh, no sleep).
 * (d) runs several waits side by side on one fake clock (helpers/capacity-wait-race.mts).
 * The fixture borrows this checkout's objects (alternates) so it holds the pool genesis commit (`poolServesRepo`).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { globSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { isAbsolute, join } from 'node:path'
import { after, describe, test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { DELIVERABLE_TIMEOUT_ENV } from '../scripts/lib/cutover-manifest-check.mts'
import { runHostDeliverableGate } from '../scripts/lib/host-deliverable-gate.mts'
import { jobDoneHeavyRunner } from '../scripts/lib/job-done-offload.mts'
import type { WaitClock } from '../scripts/lib/post-job-placement.mts'
import type { SchedulerSpawn } from '../scripts/lib/post-job-remote-offload.mts'
import { type PoolAnswer, race, type RaceEvent } from './helpers/capacity-wait-race.mts'

const ROOT = fileURLToPath(new URL('..', import.meta.url))
const BUDGET_MS = 60_000
const root = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-jd-capwait-')))
after(() => rmSync(root, { recursive: true, force: true }))
const gitEnv = {
  ...process.env,
  GIT_AUTHOR_NAME: 't',
  GIT_AUTHOR_EMAIL: 't@example.invalid',
  GIT_COMMITTER_NAME: 't',
  GIT_COMMITTER_EMAIL: 't@example.invalid',
  GIT_CONFIG_NOSYSTEM: '1',
  GIT_CONFIG_GLOBAL: '/dev/null',
}
const git = (cwd: string, args: string[]) => {
  const r = spawnSync('git', ['-C', cwd, ...args], { env: gitEnv, encoding: 'utf8' })
  return { code: r.status ?? 1, stdout: String(r.stdout ?? '').trim(), stderr: String(r.stderr) }
}
const repo = join(root, 'repo')
const sh = (...args: string[]): string => {
  const r = git(repo, args)
  assert.equal(r.code, 0, `git ${args.join(' ')}: ${r.stderr}`)
  return r.stdout
}

mkdirSync(repo)
sh('init', '-q', '-b', 'main')
const common = git(ROOT, ['rev-parse', '--git-common-dir']).stdout
const objects = join(isAbsolute(common) ? common : join(ROOT, common), 'objects')
writeFileSync(join(repo, '.git', 'objects', 'info', 'alternates'), `${objects}\n`)
writeFileSync(join(repo, 'a.txt'), 'a\n')
sh('add', '-A')
sh('commit', '-q', '-m', 'base')
sh('checkout', '-q', '-b', 'agents/feat')
writeFileSync(join(repo, 'b.txt'), 'b\n')
sh('add', '-A')
sh('commit', '-q', '-m', 'feat')

const state = join(root, 'state')
mkdirSync(state)
const pool = { nodes: [{ name: 'local', disabled: true }, 'kovo-test-nohost-1'] }
writeFileSync(join(state, 'compute-pool.json'), JSON.stringify(pool))
const promptFile = join(root, 'brief.md')
const manifest = JSON.stringify({ exit_commands: [{ id: 'proof', cmd: ['true'] }] })
writeFileSync(
  promptFile,
  `# Stream: feat\n\n## Deliverable Check\n\n\`\`\`json\n${manifest}\n\`\`\`\n`,
)

/** Fake clock: a wait advances time, no real wait. */
function fakeClock(): WaitClock & { slept: number[] } {
  let t = 0
  const slept: number[] = []
  const sleep = (ms: number) => void (slept.push(ms), (t += ms))
  return {
    slept,
    now: () => t,
    sleep,
    mark: () => ({ path: null, offset: 0 }),
    wake: (_since, ms) => (sleep(ms), 'journal_off'),
  }
}

/** pool-scheduler stand-in: `picks` answers the picks in order (last one repeats); remote-exec exits `exit`. */
function scheduler(picks: readonly string[], exit: number, seen: string[][]): SchedulerSpawn {
  let n = 0
  return args => {
    seen.push([...args])
    if (args[0] === 'pick') {
      const why = picks[Math.min(n++, picks.length - 1)]!
      const d =
        why === 'place'
          ? { action: 'place', node: 'kovo-worker-1', host: 'kovo-worker-1', leaseId: 'L1' }
          : { action: 'wait', reason: why }
      return { status: 0, stdout: `${JSON.stringify(d)}\n`, stderr: '' }
    }
    if (args[0] === 'release') return { status: 0, stdout: '{}\n', stderr: '' }
    assert.equal(args[0], 'remote-exec')
    const res = { ok: exit === 0, exitCode: exit, fallbackLocal: false }
    return { status: exit, stdout: `${JSON.stringify(res)}\n`, stderr: `remote-check exit=${exit}` }
  }
}

function gate(picks: readonly string[], exit = 0) {
  const lines: string[] = []
  const seen: string[][] = []
  const clock = fakeClock()
  const env = {
    ...gitEnv,
    KOVO_TMPDIR: root,
    KOVO_STATE_DIR: state,
    KOVO_POOL_OFF: undefined,
    [DELIVERABLE_TIMEOUT_ENV]: String(BUDGET_MS),
  }
  const verdict = runHostDeliverableGate(
    { stream: 'feat', branch: 'agents/feat', promptFile },
    {
      repoRoot: repo,
      env,
      git,
      say: l => void lines.push(l),
      runHeavy: jobDoneHeavyRunner(scheduler(picks, exit, seen), clock),
    },
  )
  const count = (verb: string) => seen.filter(a => a[0] === verb).length
  return {
    verdict,
    log: lines.join('\n'),
    picks: count('pick'),
    execs: count('remote-exec'),
    clock,
  }
}

test('(a) pool_saturated, then placed: the deliverable check runs remotely and its exit is the verdict', () => {
  const pass = gate(['pool_saturated', 'pool_saturated', 'place'], 0)
  assert.equal(pass.verdict.ok, true, JSON.stringify(pass))
  assert.equal(pass.picks, 3)
  assert.equal(pass.execs, 1)
  assert.equal(pass.clock.slept.length, 2)
  assert.match(
    pass.log,
    /POST_JOB_OFFLOAD_WAIT label=deliverable-exit-cmd reason="pick: pool_saturated"/,
  )
  assert.doesNotMatch(pass.log, /JOB_DONE_OFFLOAD_UNPLACED|DELIVERABLE_CHECK_FAILED/)

  const fail = gate(['pool_saturated', 'place'], 1)
  assert.equal(fail.verdict.ok, false, JSON.stringify(fail))
  assert.match(fail.verdict.why, /^exit=1 .*remote-check exit=1/)
  assert.equal(fail.execs, 1)
})

test('(a) priority_yield (a critical job is waiting for the nodes) is waited out like a full pool', () => {
  const r = gate(['priority_yield', 'pool_saturated', 'priority_yield', 'place'], 0)
  assert.equal(r.verdict.ok, true, JSON.stringify(r))
  assert.equal(r.picks, 4)
  assert.equal(r.execs, 1)
  assert.match(
    r.log,
    /POST_JOB_OFFLOAD_WAIT label=deliverable-exit-cmd reason="pick: priority_yield"/,
  )
  assert.doesNotMatch(r.log, /JOB_DONE_OFFLOAD_UNPLACED|DELIVERABLE_CHECK_INFRA_FAULT/)
})

test('(b) a non-capacity unplaced reason fails closed at once (no wait)', () => {
  const r = gate(['no_capacity'])
  assert.equal(r.verdict.ok, false, JSON.stringify(r))
  assert.equal(r.picks, 1)
  assert.equal(r.execs, 0)
  assert.deepEqual(r.clock.slept, [])
  assert.match(
    r.log,
    /JOB_DONE_OFFLOAD_UNPLACED kind=deliverable-exit-cmd reason="pick: no_capacity"/,
  )
  assert.match(r.verdict.why, /deliverable-exit-cmd not run \(pick: no_capacity\); failing closed/)
})

test('(c) a pool full for longer than the deliverable budget: the check still runs once, and its exit is the verdict', () => {
  const full = Array.from({ length: 10 }, () => 'pool_saturated')
  const r = gate([...full, 'place'], 1)
  assert.ok(r.clock.slept.reduce((a, b) => a + b, 0) > 3 * BUDGET_MS, `${r.clock.slept}`)
  assert.deepEqual([r.picks, r.execs], [11, 1])
  assert.match(r.verdict.why, /^exit=1 .*remote-check exit=1/)
  assert.doesNotMatch(r.log, /JOB_DONE_OFFLOAD_UNPLACED|DELIVERABLE_CHECK_INFRA_FAULT/)
  // A wait that ends without a machine still names no verdict: the typed infra fault, never a pass or a branch FAIL.
  const never = gate([...full, 'no_eligible_node'])
  assert.deepEqual([never.verdict.ok, never.execs], [false, 0])
  assert.match(never.log, /DELIVERABLE_CHECK_INFRA_FAULT job=feat branch=agents\/feat/)
})

describe('(d) commands waiting for a machine', () => {
  const FULL = 'pool_saturated'
  interface Setup {
    readonly answer: PoolAnswer
    readonly releases?: readonly number[]
    /** When each command asks first. */
    readonly from?: Readonly<Record<string, number>>
    /** The node a command's pick leaves out. */
    readonly avoid?: Readonly<Record<string, string>>
    readonly timeoutMs?: number
    readonly journalOff?: boolean
    readonly cwd?: string
  }
  /** Runs the commands; `line`: how many stand in the line at each event. */
  async function wait(o: Setup) {
    const dir = mkdtempSync(join(root, 'race-'))
    const journal = join(dir, 'pool-events.jsonl')
    writeFileSync(journal, '')
    const env = {
      ...{ PATH: process.env.PATH ?? '', HOME: dir, KOVO_STATE_DIR: state },
      KOVO_POOL_LEASES_PATH: join(dir, 'leases.json'),
      ...(o.journalOff ? { KOVO_POOL_EVENTS_OFF: '1' } : { KOVO_POOL_EVENTS_PATH: journal }),
    }
    const standing = () => globSync('pool-pick-line/*/*.json', { cwd: dir }).length
    const line: string[] = []
    const { cwd = repo, timeoutMs = Infinity, from = { a: 0 }, avoid = {} } = o
    const { events, ended } = await race({
      racers: Object.entries(from).map(([name, at]) => ({
        ...{ name, from: at, env, cwd, timeoutMs },
        avoidNode: avoid[name] ?? null,
      })),
      answer: o.answer,
      journal,
      releases: o.releases ?? [],
      seen: (e: RaceEvent) => void line.push(`${e.who} ${e.what} ${standing()}`),
    })
    const at = (who: string, what: RaceEvent['what']) =>
      events.filter(e => e.who === who && e.what === what).map(e => e.at)
    return { at, ended, line, left: standing() }
  }
  /** Within the quarter second at which a waiting process looks at the journal. */
  const soonAfter = (at: number | undefined, then: number) =>
    assert.ok(at !== undefined && at >= then && at <= then + 500, `${at} is not soon after ${then}`)

  test('a lease released 1 s after a refusal leads to a pick then', async () => {
    const freeAt = 1_600
    const r = await wait({
      answer: (_, now) => (now < freeAt ? FULL : 'place'),
      releases: [freeAt],
    })
    const picks = r.at('a', 'pick')
    assert.equal(picks.length, 2)
    soonAfter(picks[1], freeAt)
    assert.equal(r.ended.a, 'remote')
  })

  test('a lease released while the pick runs counts', async () => {
    const r = await wait({ answer: (_, now) => (now < 300 ? FULL : 'place'), releases: [300] })
    soonAfter(r.at('a', 'pick')[1], 600)
  })

  const both = { old: 0, young: 1_000 }

  test('one release: the older one asks, and its refusal answers the younger one', async () => {
    // The lease released at 5 s is too small for either; the one at 10 s has room for the one that asks first.
    const answer: PoolAnswer = (who, now) =>
      now < (who === 'old' ? 10_000 : 200_000) ? FULL : 'place'
    const r = await wait({ from: both, answer, releases: [5_000, 10_000, 200_000] })
    const [old, young] = [r.at('old', 'pick'), r.at('young', 'pick')]
    assert.equal(old.length, 3)
    soonAfter(old[1], 5_000)
    soonAfter(old[2], 10_000)
    assert.equal(r.at('old', 'run').length, 1)
    assert.deepEqual(
      young.filter(t => t > 1_000 && t < 10_000),
      [],
      'no pick of its own for the refusal at 5 s',
    )
    assert.deepEqual(r.ended, { old: 'remote', young: 'remote' })
  })

  test('the older one is placed and still runs: the younger one asks at once', async () => {
    const r = await wait({
      from: both,
      answer: (_, now) => (now < 5_000 ? FULL : 'place'),
      releases: [5_000],
    })
    const [started] = r.at('old', 'run')
    soonAfter(started, 5_600)
    const young = r.at('young', 'pick')
    assert.equal(young.length, 2)
    soonAfter(young[1], started!)
    assert.ok(r.at('old', 'end')[0]! > r.at('young', 'run')[0]!)
  })

  test('a refusal says nothing to a command that may use other nodes', async () => {
    const answer: PoolAnswer = (_, now) => (now < 10_000 ? FULL : 'place')
    const avoid = { young: 'w2' }
    const r = await wait({ from: both, answer, avoid, releases: [5_000, 10_000] })
    for (const who of ['old', 'young']) soonAfter(r.at(who, 'pick')[1], 5_000)
  })

  test('no way out leaves an entry in the line', async () => {
    const second = (then: string) => {
      let n = 0
      return { answer: () => (n++ === 0 ? FULL : then), releases: [1_600] }
    }
    const placed = await wait(second('place'))
    assert.deepEqual(placed.line, ['a pick 0', 'a pick 1', 'a run 0', 'a end 0'])
    const waited = ['a pick 0', 'a pick 1', 'a end 0']
    const threw = await wait(second('throw'))
    assert.deepEqual([threw.line, threw.ended.a], [waited, 'threw: transport broke'])
    const never = await wait(second('no_eligible_node'))
    assert.deepEqual([never.line, never.ended.a], [waited, 'routing: pick: no_eligible_node'])
    const spent = await wait({ answer: () => FULL, timeoutMs: 15_000 })
    assert.deepEqual(spent.line, waited)
    assert.match(spent.ended.a!, /^capacity: .*capacity wait spent/)
    const unserved = await wait({ answer: () => FULL, cwd: root })
    assert.deepEqual(unserved.line, ['a pick 0', 'a end 0'])
    assert.match(unserved.ended.a!, /^routing: .*repo-not-pool-served/)
    for (const r of [placed, threw, never, spent, unserved]) assert.equal(r.left, 0)
  })

  test('journal switched off: it asks again every 20 s', async () => {
    const r = await wait({
      journalOff: true,
      answer: (_, now) => (now < 40_000 ? FULL : 'place'),
      releases: [1_600],
    })
    assert.deepEqual(r.at('a', 'pick'), [0, 20_600, 41_200])
  })
})
