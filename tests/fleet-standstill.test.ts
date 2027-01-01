/**
 * The ticket worker stands still while p0/p1 tickets wait beside free machines: the real drainer daemon is alive and
 * holds, the real fleet-saturation-check judges what it started, and the real recall-factory-watchdog tells the
 * coordinator's room (a loopback server). Also: two checks in a row without facts are reported, never healthy.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import type { AddressInfo } from 'node:net'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout as sleep } from 'node:timers/promises'
import {
  progressRecorder,
  readDrainerProgress,
} from '../scripts/lib/coord-backlog-drainer-progress.mts'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { compileCacheEnv, runNode } from './helpers/drainer-fixture.ts'
import { fleetCheck, probeLine } from './helpers/fleet-check-deps.ts'
import type { ProbeLines } from './helpers/fleet-check-deps.ts'

const SCRIPTS = join(import.meta.dirname, '..', 'scripts')
const WORKERS = ['kovo-worker-1', 'kovo-worker-2']
const FREE: ProbeLines = Object.fromEntries(WORKERS.map(name => [name, probeLine(60)]))
const WAKE = '--exit-nonzero-on-underutilized'
const timeout = 30_000 // Hang guard, never a speed budget.
const hoursAgo = (h: number) => new Date(Date.now() - h * 3_600_000).toISOString()

function ticket(id: string, over: Record<string, unknown> = {}) {
  const at = hoursAgo(5)
  const files = [`notes/${id}.md`]
  const base = { source: 'fixture', track: 'qa', priority: 'p1', urgency: 'pull', status: 'open' }
  return { id, ...base, files, summary: 'Check it.', createdAt: at, updatedAt: at, ...over }
}

function fixture(t: TestContext, tickets: readonly object[]) {
  const dir = mkdtempSync(join(tmpdir(), 'fleet-standstill-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const json = (file: string, value: unknown) =>
    writeFileSync(join(dir, file), JSON.stringify(value))
  const backlog = (rows: readonly object[]) =>
    writeFileSync(join(dir, 'coord-backlog.jsonl'), rows.map(r => JSON.stringify(r)).join('\n'))
  json(
    'compute-pool.json',
    WORKERS.map(name => ({ name, reserveCoresRatio: 0, reserveRamGb: 0 })),
  )
  json('pool-leases.json', { version: 2, leases: [] })
  json('recall-funnel-latest.json', { generatedAt: new Date().toISOString() })
  const queued = ['a', 'b'].map(s => ({
    branch: `agents/${s}`,
    state: 'queued',
    enqueuedAt: new Date().toISOString(),
  }))
  json('merge-train-queue.json', { schema: 'kovo.merge-train-queue/v1', entries: queued })
  mkdirSync(join(dir, 'dag-runs'))
  backlog(tickets)
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const id = ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid']
  for (const args of [
    ['init', '-q', '-b', 'main'],
    ['commit', '-q', '--allow-empty', '-m', 'base'],
    ['update-ref', 'refs/remotes/origin/main', 'HEAD'],
  ])
    assert.equal(spawnSync('git', ['-C', repo, ...id, ...args]).status, 0)

  const env: NodeJS.ProcessEnv = {
    ...suiteStateEnv(dir),
    ...compileCacheEnv(),
    PATH: process.env.PATH,
    HOME: dir,
    KOVO_TMPDIR: dir,
    KOVO_SUBSYSTEM_LOCK_DIR: join(dir, 'subsystem-locks'),
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_OFF: '1',
    KOVO_WARM_FARM_AUTO_PAUSE: '0',
    KOVO_POOL_PROBE_FIXTURE: JSON.stringify(FREE),
  }
  const check = (probes: ProbeLines = FREE) => fleetCheck(env, probes).run('--repo', repo, WAKE)
  /** The worker's own record, as if it had last started work `h` hours ago and has held since. */
  const startedHoursAgo = (h: number, reason = 'merge-queue-depth: mergeQueueDepth 2') =>
    json('coord-backlog-drainer-progress.json', {
      schema: 'kovo.coord-backlog-drainer-progress/v1',
      recordedSince: hoursAgo(50),
      lastStartedAt: hoursAgo(h),
      hold: { at: hoursAgo(0), reason },
    })
  return { dir, env, backlog, json, check, startedHoursAgo }
}

/** The watchdog's posts to the coordinator's room, over a loopback Pino. */
async function room(t: TestContext, { dir, env }: { dir: string; env: NodeJS.ProcessEnv }) {
  const posts: string[] = []
  const server = createServer((req, res) => {
    let body = ''
    req.on('data', chunk => (body += chunk))
    req.on('end', () => {
      posts.push((JSON.parse(body) as { text: string }).text)
      res.end('{}')
    })
  })
  await new Promise<void>(done => server.listen(0, '127.0.0.1', done))
  t.after(() => server.close())
  const url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  const args = [join(SCRIPTS, 'recall-factory-watchdog.mts'), '--pino-url', url]
  return async () => {
    const run = await runNode(t, [...args, '--runs-dir', join(dir, 'runs')], env)
    assert.equal(run.code, 0, run.stderr)
    return posts.splice(0)
  }
}

test(
  'a living worker that only holds for an hour raises one alarm with its last reason',
  { timeout },
  async t => {
    const f = fixture(t, [ticket('wait-p1'), ticket('later', { priority: 'p2' })])
    const policy = {
      mode: 'proof-gt-war-room',
      resumeMode: 'proof-gt-war-room',
      maxMergeQueueDepth: 2,
    }
    f.json('drainer-policy.json', { schema: 'kovo_drainer_policy_v1', ...policy, updatedAt: null })
    const daemon = [join(SCRIPTS, 'coord-backlog-drainer.mts'), '--daemon', '--interval', '600']
    const { child } = spawnDisposable(t, process.execPath, [...daemon, '--quiet'], {
      env: f.env,
      stdio: ['ignore', 'ignore', 'pipe'],
    })
    let err = ''
    child.stderr?.setEncoding('utf8').on('data', (chunk: string) => (err += chunk))
    while (readDrainerProgress(f.dir) === null) {
      assert.ok(!t.signal.aborted && child.exitCode === null, err)
      await sleep(20)
    }
    const own = readDrainerProgress(f.dir)!
    assert.equal(own.lastStartedAt, null)
    assert.match(own.hold!.reason, /^merge-queue-depth: mergeQueueDepth 2, maxMergeQueueDepth 2$/)
    // Only the clock is moved: the record is the daemon's own, and the daemon lives on.
    f.json('coord-backlog-drainer-progress.json', { ...own, lastStartedAt: hoursAgo(2) })

    const first = await f.check()
    assert.equal(first.status, 0, first.stderr)
    assert.doesNotMatch(first.stdout, /STANDSTILL/)
    const second = await f.check()
    assert.equal(child.exitCode, null)
    assert.equal(second.status, 10, second.stderr)
    assert.match(
      second.stdout,
      /<pino-msg to="coordinator" kind="task">\nGet the ticket worker starting work again\n.*1 p0\/p1 ticket\(s\) could start \(first: `wait-p1`\) and 2 machine\(s\) are free .*since \S+ \(120 min\)\. Its last reason, at \S+: merge-queue-depth: mergeQueueDepth 2, maxMergeQueueDepth 2\.\n<\/pino-msg>/,
    )
    assert.equal(second.stdout.match(/<pino-msg/g)?.length, 1)
    const repeat = await f.check()
    assert.equal(repeat.status, 0, repeat.stderr)
    assert.doesNotMatch(repeat.stdout, /<pino-msg/)

    const told = await room(t, f)
    const posts = await told()
    assert.equal(posts.length, 1)
    assert.match(posts[0]!, /FLEET_STALLED: 1 p0\/p1 ticket.*merge-queue-depth/)
    t.diagnostic(posts[0]!)
    // Another reason for the same standstill is not another message.
    f.startedHoursAgo(2, 'red-lock')
    await f.check()
    assert.deepEqual(await told(), [])
  },
)

test(
  'no alarm for a busy fleet, an empty one, a working worker or a fresh ticket',
  { timeout },
  async t => {
    const f = fixture(t, [ticket('wait-p1')])
    // A living worker that does nothing, so the check never runs a drain pass (and a real dispatch) of its own.
    const idle = ['-e', 'setInterval(() => {}, 1e6)', 'coord-backlog-drainer.mts']
    const { child } = spawnDisposable(t, process.execPath, idle, { stdio: 'ignore' })
    f.json('coord-backlog-drainer.pid', child.pid)
    const quiet = async (what: string, probes?: ProbeLines) => {
      for (const round of [1, 2, 3]) {
        const { stdout, stderr } = await f.check(probes)
        assert.match(stdout, /^\*\*/, stderr)
        assert.doesNotMatch(stdout, /STANDSTILL/, `${what}, check ${round}`)
      }
      // Forget the sightings between the cases.
      rmSync(join(f.dir, 'fleet-saturation-ticks.json'))
    }
    f.startedHoursAgo(3)
    await quiet('no machine free', Object.fromEntries(WORKERS.map(name => [name, probeLine(5)])))
    f.startedHoursAgo(0.5)
    await quiet('started half an hour ago')
    f.startedHoursAgo(3)
    f.backlog([])
    await quiet('no ticket')
    f.backlog([ticket('low', { priority: 'p2' }), ticket('asked', { urgency: 'interrupt' })])
    await quiet('no p0/p1 ticket the worker may pull')
    const files = ['notes/shared.md']
    f.backlog([
      ticket('held', { files }),
      ticket('runs', { files, status: 'claimed', claimedBy: 'x' }),
    ])
    await quiet('its files are in work')
    f.backlog([ticket('fresh', { updatedAt: hoursAgo(0.2) })])
    await quiet('filed minutes ago')
    // The same facts with an old ticket do alarm.
    f.backlog([ticket('old')])
    await f.check()
    assert.match((await f.check()).stdout, /DISPATCH_STANDSTILL/)
  },
)

test(
  'two checks in a row without facts are reported; one is not, and a good one ends it',
  { timeout },
  async t => {
    const f = fixture(t, [])
    const told = await room(t, f)
    const silent = Object.fromEntries(WORKERS.map(name => [name, null]))
    const failed = async () => {
      const run = await f.check(silent)
      assert.equal(run.status, 1)
      assert.match(run.stderr, /no machine answered: kovo-worker-1 fixture_offline/)
    }
    await failed()
    assert.deepEqual(await told(), [])
    await failed()
    const posts = await told()
    assert.equal(posts.length, 1)
    assert.match(
      posts[0]!,
      /FLEET_CHECK_FAILED: .*failed 2 time\(s\) in a row.*no machine answered/,
    )
    await failed()
    assert.deepEqual(await told(), [], 'one message per cooldown')

    assert.equal((await f.check()).status, 0)
    const ticks = readFileSync(join(f.dir, 'fleet-saturation-ticks.json'), 'utf8')
    assert.equal(JSON.parse(ticks).failures, null)
    // One silent machine beside one that answers is no failure.
    const one = await f.check({ ...FREE, 'kovo-worker-2': null })
    assert.equal(one.status, 0, one.stderr)
    assert.match(one.stdout, /`kovo-worker-2` offline/)
  },
)

test('the worker records a start, keeps it while it holds, and only the lock holder writes', t => {
  const dir = mkdtempSync(join(tmpdir(), 'drainer-progress-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const warnings: string[] = []
  let owns = false
  const record = progressRecorder(
    dir,
    () => owns,
    line => warnings.push(line),
  )
  record({ status: 'dispatched', ids: ['a'] })
  assert.equal(readDrainerProgress(dir), null)
  owns = true
  record({ status: 'dispatched', ids: ['a'] })
  const started = readDrainerProgress(dir)!
  assert.ok(started.lastStartedAt !== null && started.hold === null)
  record({ status: 'woken', by: 'SIGUSR1' })
  const skippedBriefLint = [
    { id: 'b', reason: 'empty brief' },
    { id: 'c', reason: 'x' },
  ]
  record({ status: 'blocked', reason: 'no-eligible-items', skippedBriefLint })
  const held = readDrainerProgress(dir)!
  assert.equal(held.lastStartedAt, started.lastStartedAt)
  assert.equal(
    held.hold?.reason,
    'no-eligible-items: skippedBriefLint 2 item(s), first: id b, reason empty brief',
  )
  // A dispatch that hands back every ticket started nothing; one that keeps a ticket did.
  const back = { status: 'dispatch-requeued', ids: ['b', 'c'], cause: 'queue-wait' }
  record({ status: 'dispatched', ids: ['b', 'c'] })
  record({ ...back, released: ['b', 'c'] })
  const bounced = readDrainerProgress(dir)!
  assert.equal(bounced.lastStartedAt, started.lastStartedAt)
  assert.match(bounced.hold!.reason, /^dispatch-requeued: .*cause queue-wait/)
  record({ status: 'dispatched', ids: ['b', 'c'] })
  const kept = readDrainerProgress(dir)!
  record({ ...back, released: ['b'] })
  assert.deepEqual(readDrainerProgress(dir), kept)
  writeFileSync(join(dir, 'coord-backlog-drainer-progress.json'), '{}')
  record({ status: 'dispatched' })
  assert.match(warnings.join(), /cannot record drainer progress/)
})
