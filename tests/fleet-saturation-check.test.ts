import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { once } from 'node:events'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { spawnDisposable } from './helpers/disposable.ts'
import { fleetCheck, probeLine } from './helpers/fleet-check-deps.ts'
import type { CheckRun } from './helpers/fleet-check-deps.ts'

const WORKERS = ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3', 'kovo-worker-4']
const MEASURED_HEADROOM = [57, 61, 38, 0]
// Open backlog with zero admitted coding work: the work-conservation invariant's violation condition.
const MEASURED_WORK = { queued: 5, inFlight: 2, openBacklog: 26, codingJobs: 0 }
const GIT_ID = ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid']

/** A throwaway repo (`main` == `origin/main`): the check reads branches and recall merges from `--repo`, never this checkout. */
function gitFixture(dir: string) {
  const repo = join(dir, 'repo')
  mkdirSync(repo)
  const git = (args: string[], env: Record<string, string> = {}) => {
    const r = spawnSync('git', ['-C', repo, ...GIT_ID, ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...env },
    })
    assert.equal(r.status, 0, r.stderr)
    return r.stdout.trim()
  }
  git(['init', '-q', '-b', 'main'])
  git(['commit', '-q', '--allow-empty', '-m', 'base'])
  git(['update-ref', 'refs/remotes/origin/main', 'HEAD'])
  /** An `agents/<stream>` branch whose tip commit is `ageMin` minutes old. */
  const branch = (stream: string, ageMin: number) => {
    const date = `@${Math.floor(Date.now() / 1000) - ageMin * 60} +0000`
    const tree = git(['rev-parse', 'main^{tree}'])
    const env = { GIT_COMMITTER_DATE: date, GIT_AUTHOR_DATE: date }
    const sha = git(['commit-tree', tree, '-p', 'main', '-m', stream], env)
    git(['update-ref', `refs/heads/agents/${stream}`, sha])
    return sha
  }
  return { repo, branch, git }
}

function fixture(
  t: TestContext,
  headroom: (number | null)[],
  work: {
    queued?: number
    inFlight?: number
    openBacklog?: number
    skipped?: number
    codingJobs?: number
    localCoding?: boolean
    tickets?: { branch: string; state: string }[]
  } = {},
) {
  const dir = mkdtempSync(join(tmpdir(), 'fleet-saturation-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const json = (file: string, value: unknown) => {
    mkdirSync(join(dir, file, '..'), { recursive: true })
    writeFileSync(join(dir, file), JSON.stringify(value))
  }

  const headroomByHost = [...headroom, 100]
  const hosts = [...WORKERS, 'other-worker']
  // The scheduler's real probe wire fields per host (null: offline). 100 cores and no reserve make the ratio exact.
  const probes = Object.fromEntries(
    hosts.map((host, i) => {
      const pct = headroomByHost[i]
      return [host, pct === null || pct === undefined ? null : probeLine(pct)]
    }),
  )
  json(
    'compute-pool.json',
    // The registry is the one source of remote workers: a parked (disabled) node is never reported.
    hosts.map(name => ({
      name,
      reserveCoresRatio: 0,
      reserveRamGb: 0,
      disabled: !WORKERS.includes(name),
    })),
  )

  const now = Date.now()
  const lease = (id: string, node: string, jobKind: string) => ({
    id,
    node,
    jobKind,
    pid: process.pid,
    startedAt: now - 90_000,
    expiresAt: now + 60_000,
    ramGb: 0,
    cores: 0,
    containers: 0,
  })
  json('pool-leases.json', {
    version: 2,
    leases: [
      ...(work.localCoding ? [lease('local-coding', 'local', 'coding-worker')] : []),
      lease('remote-gate', WORKERS[2], 'worker-gate'),
      ...Array.from({ length: work.codingJobs ?? 2 }, (_, i) =>
        lease(`coding-${i}`, WORKERS[i], 'coding-worker'),
      ),
    ],
  })
  json('merge-train-queue.json', {
    schema: 'kovo.merge-train-queue/v1',
    entries: [
      ...Array.from({ length: work.queued ?? 0 }, () => ({ state: 'queued' })),
      ...Array.from({ length: work.inFlight ?? 0 }, () => ({ state: 'in_flight' })),
      { state: 'landed' },
      ...(work.tickets ?? []),
    ],
  })
  json('dag-runs/live/meta.json', {
    pid: process.pid,
    closed: false,
    nodes: Array.from({ length: work.skipped ?? 0 }, () => ({ status: 'skipped-upstream-failed' })),
  })
  json('dag-runs/closed/meta.json', {
    pid: process.pid,
    closed: true,
    nodes: [{ status: 'skipped-upstream-failed' }],
  })
  json('recall-funnel-latest.json', { generatedAt: new Date(now).toISOString() })
  const backlog = (id: string, status: string) =>
    JSON.stringify({
      id,
      status,
      source: 'fixture',
      track: 'ops',
      priority: 'p2',
      urgency: 'pull',
      files: ['scripts/example.mts'],
      summary: 'Maintain the fixture',
      createdAt: '2026-12-13T00:00:00Z',
      updatedAt: '2026-12-13T00:00:00Z',
    })
  writeFileSync(
    join(dir, 'coord-backlog.jsonl'),
    [
      ...Array.from({ length: work.openBacklog ?? 0 }, (_, i) => backlog(`open-${i}`, 'open')),
      backlog('claimed', 'claimed'),
    ].join('\n'),
  )

  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !key.startsWith('KOVO_')),
  )
  const runEnv = {
    ...env,
    KOVO_STATE_DIR: dir,
    KOVO_GATE_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_OFF: '1',
  }
  const { repo, branch, git } = gitFixture(dir)
  const explicit = fleetCheck(runEnv, probes)
  const implicit = fleetCheck({ ...runEnv, GIT_DIR: join(repo, '.git') }, probes)
  return {
    dir,
    branch,
    git,
    runEnv,
    /** One in-process check tick against the fixture repo. */
    run: (...args: string[]) => explicit.run('--repo', repo, ...args),
    /** The real check script, end to end. */
    runCli: (...args: string[]) => explicit.runCli('--repo', repo, ...args),
    runWithImplicitRepo: (...args: string[]) => implicit.run(...args),
  }
}

const worker = (name: string, pct: number) => ({
  name,
  online: true,
  headroomPct: pct,
  cpuOccupancyPct: 100 - pct,
  admissible: pct >= 22, // the scheduler's standard (coding-worker) admission floor
})

test('reports a work-conservation violation held for two ticks in report-only JSON', async t => {
  const { run } = fixture(t, MEASURED_HEADROOM, { ...MEASURED_WORK, skipped: 2 })
  const first = await run('--json')
  assert.equal(first.status, 0, first.stderr)
  assert.equal(JSON.parse(first.stdout).workConservation.kind, 'violation_pending')
  const result = await run('--json')
  assert.equal(result.status, 0, result.stderr)
  const report = JSON.parse(result.stdout)
  assert.equal(report.verdict, 'UNDERUTILIZED')
  assert.equal(report.workConservation.kind, 'violation')
  assert.equal(report.workConservation.ticks, 2)
  assert.deepEqual(
    report.remoteWorkers,
    WORKERS.map((name, i) => worker(name, MEASURED_HEADROOM[i])),
  )
  assert.deepEqual(report.admissibleNodes, WORKERS.slice(0, 3))
  assert.equal(report.trainDepth, 7)
  assert.equal(report.activeLeases, 1)
  assert.equal(report.codingAdmitted, 0)
  assert.equal(report.activeDags, 1)
  assert.equal(report.skippedUpstreamFailed, 2)
  assert.deepEqual(report.anomalies, ['DAG_BLOCKED'])
  assert.equal(report.openBacklog, 26)
})

test('prints a single Markdown paragraph with an action for the coordinator and defaults to exit 0', async t => {
  const { run } = fixture(t, MEASURED_HEADROOM, { ...MEASURED_WORK, skipped: 2 })
  assert.equal((await run('--markdown')).status, 0)
  const result = await run('--markdown')
  assert.equal(result.status, 0, result.stderr)
  assert.equal(result.stdout.trimEnd().split('\n').length, 1)
  assert.match(result.stdout, /^\*\*UNDERUTILIZED\*\*: violation for 2 tick\(s\) since \S+\./)
  assert.match(
    result.stdout,
    /Open backlog 26; 3 admissible node\(s\) \(admission floor 22% headroom\); 0 coding job\(s\) admitted\./,
  )
  assert.match(
    result.stdout,
    /Merge-train depth 7\. Active DAGs 1 with 2 `skipped-upstream-failed` nodes\. Active leases 1\./,
  )
  assert.match(
    result.stdout,
    /@coordinator should dispatch ready backlog items to the admissible idle nodes\./,
  )
})

test('exits 0 when no remote worker clears the admission floor despite open work', async t => {
  const { run } = fixture(t, [21, 10, 5, 0], MEASURED_WORK)
  for (let tick = 0; tick < 2; tick++) {
    const result = await run('--json', '--exit-nonzero-on-underutilized')
    assert.equal(result.status, 0, result.stderr)
    const report = JSON.parse(result.stdout)
    assert.equal(report.verdict, 'WORK_CONSERVING')
    assert.deepEqual(report.workConservation, { kind: 'conserving', reason: 'no_admissible_node' })
  }
})

test('exits 0 with spare capacity and no work waiting', async t => {
  const { run } = fixture(t, [72, 65, 58, 0])
  const result = await run('--json', '--exit-nonzero-on-underutilized')
  assert.equal(result.status, 0, result.stderr)
  assert.deepEqual(JSON.parse(result.stdout).workConservation, {
    kind: 'conserving',
    reason: 'no_open_backlog',
  })
})

test('one admitted coding job anywhere in the pool conserves work; offline workers are never admissible', async t => {
  for (const work of [{ codingJobs: 1 }, { codingJobs: 0, localCoding: true }]) {
    const { run } = fixture(t, [56, 44, null, null], { ...MEASURED_WORK, ...work })
    for (let tick = 0; tick < 2; tick++) {
      const result = await run('--json', '--exit-nonzero-on-underutilized')
      assert.equal(result.status, 0, result.stderr)
      const report = JSON.parse(result.stdout)
      assert.equal(report.codingAdmitted, 1)
      assert.deepEqual(report.admissibleNodes, WORKERS.slice(0, 2))
      assert.equal(report.remoteWorkers[2].online, false)
      assert.deepEqual(report.workConservation, { kind: 'conserving', reason: 'coding_admitted' })
    }
  }
})

test('fails closed when the merge train is unreadable', async t => {
  const { dir, run } = fixture(t, MEASURED_HEADROOM, MEASURED_WORK)
  writeFileSync(join(dir, 'merge-train-queue.json'), '{}')
  const result = await run('--json', '--exit-nonzero-on-underutilized')
  assert.equal(result.status, 1, result.stderr)
  assert.equal(result.stdout, '')
  assert.match(result.stderr, /train: merge-train queue .*unexpected schema/)
})

test('bounds source reads during lease-ledger lock contention', t => {
  const { dir, runCli } = fixture(t, MEASURED_HEADROOM, MEASURED_WORK)
  writeFileSync(join(dir, 'pool-leases.json.lock'), `${process.pid}:held-by-test`)
  // The local snapshot has its own budget (not the SSH one); a held ledger lock outlasts it and fails closed.
  const result = runCli(
    '--json',
    '--exit-nonzero-on-underutilized',
    '--ssh-timeout-ms',
    '300',
    '--snapshot-timeout-ms',
    '1000',
  )
  assert.equal(result.status, 1, result.stderr)
  assert.equal(result.stdout, '')
  assert.match(result.stderr, /fleet-snapshot\.mts: timed out after 1000 ms/)
})

const ALERT_STATE = 'fleet-saturation-alert-state.json'
const setSkipped = (dir: string, skipped: number) =>
  writeFileSync(
    join(dir, 'dag-runs', 'live', 'meta.json'),
    JSON.stringify({
      pid: process.pid,
      closed: false,
      nodes: Array.from({ length: skipped }, () => ({ status: 'skipped-upstream-failed' })),
    }),
  )
const wakeTick = async (run: (...args: string[]) => Promise<CheckRun>, ...extra: string[]) => {
  const r = await run('--json', '--exit-nonzero-on-underutilized', ...extra)
  assert.ok(r.status === 0 || r.status === 10, String(r.stderr))
  return { status: r.status, report: JSON.parse(String(r.stdout)) }
}

test('dedup: an unchanged coordinator anomaly re-wakes once per cooldown; --no-dedup and expiry alert again', async t => {
  const { dir, run } = fixture(t, MEASURED_HEADROOM, { skipped: 1 })
  const first = await wakeTick(run)
  assert.equal(first.status, 10)
  assert.deepEqual(first.report.wakeRooms, ['@coordinator'])
  assert.equal(first.report.suppressed, false)
  assert.equal(first.report.alerts[0].kind, 'alert')

  const repeat = await wakeTick(run)
  assert.equal(repeat.status, 0, 'an identical signature inside the 2h cooldown must not re-wake')
  assert.deepEqual(repeat.report.anomalies, ['DAG_BLOCKED'])
  assert.deepEqual(repeat.report.wakeRooms, [])
  assert.equal(repeat.report.suppressed, true)
  assert.equal(repeat.report.suppressReason, 'cooldown_dedup')
  assert.equal(repeat.report.alerts[0].kind, 'suppressed')
  assert.equal(repeat.report.alerts[0].signature, first.report.alerts[0].signature)
  const ends = Date.parse(repeat.report.alerts[0].cooldownEndsAtIso)
  assert.equal(ends - Date.parse(repeat.report.alerts[0].lastAlertedAtIso), 2 * 3600 * 1000)

  assert.equal((await wakeTick(run, '--no-dedup')).status, 10)
  assert.equal((await wakeTick(run)).status, 0, '--no-dedup advanced the alert state')
  assert.equal(
    (await wakeTick(run, '--cooldown-sec', '0')).status,
    10,
    'an expired cooldown re-alerts',
  )
  const state = JSON.parse(readFileSync(join(dir, ALERT_STATE), 'utf8'))
  assert.equal(state.lastAlertedByRoom['@coordinator'].signature, first.report.alerts[0].signature)

  // Report-only runs never consult or advance the wake state.
  const reportOnly = await run('--json')
  assert.equal(reportOnly.status, 0, reportOnly.stderr)
  assert.deepEqual(JSON.parse(reportOnly.stdout).dedup, { kind: 'disabled', reason: 'report_only' })
  assert.deepEqual(JSON.parse(readFileSync(join(dir, ALERT_STATE), 'utf8')), state)
})

test('dedup: a new coordinator anomaly changes the signature and wakes at once', async t => {
  const { dir, run } = fixture(t, MEASURED_HEADROOM, { skipped: 1 })
  assert.equal((await wakeTick(run)).status, 10)
  const old = '2020-01-01T00:00:00Z'
  writeFileSync(
    join(dir, 'coord-backlog.jsonl'),
    `${JSON.stringify({
      id: 'recall-stall-fixture',
      status: 'open',
      source: 'fixture',
      track: 'recall',
      priority: 'p0',
      urgency: 'pull',
      files: ['scripts/example.mts'],
      summary: 'Recall fixture row',
      createdAt: old,
      updatedAt: old,
    })}\n`,
  )
  const changed = await wakeTick(run)
  assert.equal(changed.status, 10, JSON.stringify(changed.report.alerts))
  assert.deepEqual(changed.report.anomalies, ['RECALL_MERGE_STALL', 'DAG_BLOCKED'])
  assert.deepEqual(changed.report.wakeRooms, ['@coordinator'])
  assert.equal((await wakeTick(run)).status, 0)
})

test('dedup: anomalies that clear reset the signature, so a recurrence wakes immediately', async t => {
  const { dir, run } = fixture(t, MEASURED_HEADROOM, { skipped: 1 })
  assert.equal((await wakeTick(run)).status, 10)
  setSkipped(dir, 0)
  const clear = await wakeTick(run)
  assert.equal(clear.status, 0)
  assert.deepEqual(clear.report.anomalies, [])
  const state = JSON.parse(readFileSync(join(dir, ALERT_STATE), 'utf8'))
  assert.equal(state.lastSignature, null)
  assert.deepEqual(state.lastAlertedByRoom, {})
  setSkipped(dir, 1)
  assert.equal((await wakeTick(run)).status, 10)
})

test('routing: CANARY_STALE alone goes to @foundry-warm-farm-ops and never wakes @coordinator', async t => {
  const { dir, run } = fixture(t, MEASURED_HEADROOM)
  rmSync(join(dir, 'recall-funnel-latest.json'))
  const reportFile = join(dir, 'last.md')
  const r = await run('--json', '--exit-nonzero-on-underutilized', '--report-file', reportFile)
  assert.equal(r.status, 0, r.stderr)
  const report = JSON.parse(r.stdout)
  assert.deepEqual(report.anomalies, ['CANARY_STALE'])
  assert.deepEqual(report.wakeRooms, ['@foundry-warm-farm-ops'])
  assert.deepEqual(
    report.alerts.map((a: { room: string; anomalies: string[] }) => [a.room, a.anomalies]),
    [['@foundry-warm-farm-ops', ['CANARY_STALE']]],
  )
  const md = readFileSync(reportFile, 'utf8')
  assert.ok(md.includes('Route to @foundry-warm-farm-ops: CANARY_STALE. No @coordinator wake.'), md)
  assert.ok(!md.includes('Wake @coordinator'), md)
  // A coordinator anomaly beside it wakes @coordinator with only its own anomalies.
  setSkipped(dir, 1)
  const both = await wakeTick(run)
  assert.equal(both.status, 10)
  assert.deepEqual(both.report.wakeRooms, ['@coordinator'])
  assert.equal(
    both.report.alerts.find((a: { room: string }) => a.room === '@foundry-warm-farm-ops').kind,
    'suppressed',
  )
})

test('an unreadable alert state fails closed instead of resetting into a re-wake', async t => {
  const { dir, run } = fixture(t, MEASURED_HEADROOM, { skipped: 1 })
  writeFileSync(join(dir, ALERT_STATE), '{"schema":"other"}')
  const r = await run('--json', '--exit-nonzero-on-underutilized')
  assert.equal(r.status, 1, r.stderr)
  assert.match(r.stderr, /fleet-saturation-alert-state\.json has an unexpected schema/)
})

test('a failed optional snapshot section is reported, never fatal', async t => {
  const { dir, run } = fixture(t, MEASURED_HEADROOM)
  writeFileSync(join(dir, 'wave-ledger.json'), '{not json')
  const r = await run('--json', '--exit-nonzero-on-underutilized')
  assert.equal(r.status, 0, r.stderr)
  const report = JSON.parse(r.stdout)
  assert.deepEqual(
    report.snapshotErrors.map((e: { section: string }) => e.section),
    ['waves'],
  )
  assert.equal(report.workConservation.kind, 'conserving')
})

test('UNENQUEUED_CLEAN_BRANCHES: idle branches ahead of origin/main with no ticket wake @coordinator once per cooldown', async t => {
  const tickets = [
    { branch: 'agents/queued', state: 'queued' },
    { branch: 'agents/in-flight', state: 'in_flight' },
    { branch: 'agents/landed', state: 'landed' },
    // A failed ticket bounced out of the train (e.g. a transient red-main lock): un-enqueued again.
    { branch: 'agents/bounced', state: 'failed' },
  ]
  const { branch, git, run } = fixture(t, MEASURED_HEADROOM, { tickets })
  const idle = branch('pgt4-vobm-parent-tenant-swap-solo', 25)
  const bounced = branch('bounced', 11)
  branch('fresh', 3) // still inside the 10-minute window
  const merged = branch('merged', 120)
  git(['update-ref', 'refs/remotes/origin/main', merged])
  // Use the tracking ref even if another ref has the same shorthand. The stale branches
  // diverged from main but still contain commits that have not landed.
  git(['tag', 'origin/main', bounced])
  for (const s of ['queued', 'in-flight', 'landed']) branch(s, 60)

  const first = await wakeTick(run)
  assert.equal(first.status, 10, JSON.stringify(first.report.alerts))
  assert.deepEqual(first.report.anomalies, ['UNENQUEUED_CLEAN_BRANCHES'])
  assert.deepEqual(
    first.report.unenqueuedCleanBranches.map((b: { branch: string; sha: string }) => [
      b.branch,
      b.sha,
    ]),
    [
      ['agents/bounced', bounced],
      ['agents/pgt4-vobm-parent-tenant-swap-solo', idle],
    ],
  )
  assert.equal(first.report.unenqueuedCleanBranches[1].ageMin, 25)
  // The same anomaly inside the 2h cooldown never re-wakes, even with another idle branch beside it.
  branch('another', 40)
  const repeat = await wakeTick(run)
  assert.equal(repeat.status, 0)
  assert.equal(repeat.report.unenqueuedCleanBranches.length, 3)
  assert.equal(repeat.report.alerts[0].kind, 'suppressed')

  const md = await run('--markdown', '--un-enqueued-age-min', '30')
  assert.equal(md.status, 0, md.stderr)
  assert.match(
    md.stdout,
    /UNENQUEUED_CLEAN_BRANCHES: `agents\/another` \(40 min\) sit ahead of origin\/main/,
  )
  assert.ok(!md.stdout.includes('pgt4-vobm'), 'the age floor is operator-tunable')
})

test('UNENQUEUED_CLEAN_BRANCHES: a branch declared by a live kovo-dispatch is never reported', async t => {
  const { dir, branch, run, runEnv } = fixture(t, MEASURED_HEADROOM)
  branch('working', 30)
  const fake = join(dir, 'kovo-dispatch.mjs')
  writeFileSync(fake, 'setInterval(() => {}, 1000)\n')
  const { child, killGroup } = spawnDisposable(t, process.execPath, [fake, '--stream', 'working'], {
    env: runEnv,
    stdio: 'ignore',
  })
  await once(child, 'spawn')
  const owned = JSON.parse((await run('--json')).stdout)
  assert.deepEqual(owned.unenqueuedCleanBranches, [])
  assert.deepEqual(owned.anomalies, [])
  await killGroup()
  const orphan = JSON.parse((await run('--json')).stdout)
  assert.deepEqual(
    orphan.unenqueuedCleanBranches.map((b: { branch: string }) => b.branch),
    ['agents/working'],
  )
})

test('unenqueued branch checks require a repo paired with the queue and an exact tracking ref', async t => {
  const { branch, git, run, runWithImplicitRepo } = fixture(t, MEASURED_HEADROOM)
  branch('idle', 25)
  const implicit = await wakeTick(runWithImplicitRepo)
  assert.equal(implicit.status, 0)
  assert.deepEqual(implicit.report.unenqueuedCleanBranches, [])
  assert.deepEqual(implicit.report.snapshotErrors, [
    { section: 'unenqueuedCleanBranches', message: 'a custom merge train queue requires --repo' },
  ])

  git(['update-ref', '-d', 'refs/remotes/origin/main'])
  git(['tag', 'origin/main', 'main'])
  const missing = await wakeTick(run)
  assert.equal(missing.status, 0)
  assert.deepEqual(missing.report.unenqueuedCleanBranches, [])
  assert.deepEqual(missing.report.snapshotErrors, [
    { section: 'unenqueuedCleanBranches', message: 'missing refs/remotes/origin/main' },
  ])
})
