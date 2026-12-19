import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { fleetCheck, probeLine } from './helpers/fleet-check-deps.ts'

const SCRIPT = join(import.meta.dirname, '..', 'scripts', 'fleet-saturation-check.mts')
// Non-legacy names on purpose: the check must report exactly the registry's remote nodes.
const POOL = [
  { name: 'wan-burst-a', headroomPct: 70 },
  { name: 'wan-burst-b', headroomPct: 15 }, // below the scheduler's 22% coding admission floor
  { name: 'lan-box-c', headroomPct: 55 },
]
const PARKED = 'parked-node'

type Work = {
  openBacklog?: number
  codingLeases?: number
  headroomPct?: number
  env?: Record<string, string>
}

function backlogLine(id: string, status: string): string {
  return JSON.stringify({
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
}

function fixture(t: TestContext, work: Work = {}) {
  const pool = POOL.map(n => ({ ...n, headroomPct: work.headroomPct ?? n.headroomPct }))
  const dir = mkdtempSync(join(tmpdir(), 'fleet-saturation-pool-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const json = (file: string, value: unknown) => {
    mkdirSync(join(dir, file, '..'), { recursive: true })
    writeFileSync(join(dir, file), JSON.stringify(value))
  }
  const calls = join(dir, 'ssh-calls')
  // The `ssh` shim on PATH records each wire call (host, ConnectTimeout) and answers the scheduler's probe.
  // Legacy kovo-worker-* hosts would answer too, so any hardcoded fallback would surface in the report.
  const answers = [
    ...pool.map(n => [n.name, n.headroomPct] as const),
    ...[1, 2, 3, 4].map(i => [`kovo-worker-${i}`, 99] as const),
    [PARKED, 99] as const,
  ].map(
    ([host, pct]) => `  ${host}) printf '%s\\n' '${100 - pct} 0 100 104857600 104857600 1 0' ;;`,
  )
  writeFileSync(
    join(dir, 'ssh'),
    `#!/bin/sh\nprintf '%s %s\\n' "$6" "$2" >> '${calls}'\ncase "$6" in\n${answers.join('\n')}\n  *) exit 255 ;;\nesac\n`,
    { mode: 0o700 },
  )
  json('compute-pool.json', [
    ...POOL.map(n => ({ name: n.name, reserveCoresRatio: 0, reserveRamGb: 0 })),
    { name: PARKED, reserveCoresRatio: 0, reserveRamGb: 0, disabled: true },
  ])
  const now = Date.now()
  json('pool-leases.json', {
    version: 2,
    leases: Array.from({ length: work.codingLeases ?? 0 }, (_, i) => ({
      id: `coding-${i}`,
      node: 'local',
      jobKind: 'coding-worker',
      pid: process.pid,
      startedAt: now - 90_000,
      expiresAt: now + 60_000,
      ramGb: 0,
      cores: 0,
      containers: 0,
    })),
  })
  json('merge-train-queue.json', { schema: 'kovo.merge-train-queue/v1', entries: [] })
  json('dag-runs/live/meta.json', { pid: process.pid, closed: false, nodes: [] })
  // Canary-10 scored after every `main` commit: CANARY_STALE (a wake anomaly) stays out of the work tests.
  json('recall-funnel-latest.json', { generatedAt: new Date(now).toISOString() })
  writeFileSync(
    join(dir, 'coord-backlog.jsonl'),
    Array.from({ length: work.openBacklog ?? 0 }, (_, i) => backlogLine(`open-${i}`, 'open')).join(
      '\n',
    ),
  )

  const env = Object.fromEntries(
    Object.entries(process.env).filter(([key]) => !key.startsWith('KOVO_')),
  )
  const runEnv = {
    ...env,
    PATH: [dir, env.PATH].join(delimiter),
    HOME: dir, // a stray default write under ~/runs would land here, never on the host
    KOVO_STATE_DIR: dir,
    KOVO_GATE_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_OFF: '1',
    ...work.env,
  }
  const probes = Object.fromEntries(pool.map(n => [n.name, probeLine(n.headroomPct)]))
  return {
    dir,
    ticksPath: join(dir, 'fleet-saturation-ticks.json'),
    sshCalls: () =>
      readFileSync(calls, 'utf8')
        .trim()
        .split('\n')
        .map(line => line.split(' ')),
    /** One in-process check tick; the scheduler reads fixed probes (the pool registry stays the node source). */
    run: fleetCheck(runEnv, probes).run,
    /** The real check script end to end, its scheduler probing each node through the `ssh` shim. */
    runCli: (...args: string[]) => {
      const result = spawnSync(process.execPath, [SCRIPT, ...args], {
        encoding: 'utf8',
        timeout: 4500,
        env: runEnv,
      })
      assert.ifError(result.error)
      return result
    },
  }
}

test('discovers remote workers from compute-pool.json with no hardcoded fallback', t => {
  const { dir, runCli, sshCalls } = fixture(t)
  const result = runCli('--json')
  assert.equal(result.status, 0, result.stderr)
  assert.equal(
    existsSync(join(dir, 'runs')),
    false,
    'no --report-file: nothing written under ~/runs',
  )
  const report = JSON.parse(result.stdout)
  assert.deepEqual(
    report.remoteWorkers,
    POOL.map(n => ({
      name: n.name,
      online: true,
      headroomPct: n.headroomPct,
      cpuOccupancyPct: 100 - n.headroomPct,
      admissible: n.headroomPct >= 22,
    })),
  )
  assert.deepEqual(report.admissibleNodes, ['wan-burst-a', 'lan-box-c'])
  assert.equal(report.admissionFloorPct, 22)
  assert.deepEqual(
    [...new Set(sshCalls().map(([host]) => host))].sort(),
    POOL.map(n => n.name).sort(),
  )
})

test('defaults to a WAN-safe ssh timeout on the wire', t => {
  const { runCli, sshCalls } = fixture(t)
  const result = runCli('--json')
  assert.equal(result.status, 0, result.stderr)
  const { sshTimeoutMs } = JSON.parse(result.stdout)
  assert.ok(sshTimeoutMs >= 1500, `default ssh timeout ${sshTimeoutMs} ms is not WAN-safe`)
  const connect = `ConnectTimeout=${Math.ceil(sshTimeoutMs / 1000)}`
  assert.ok(
    sshCalls().every(([, opt]) => opt === connect),
    JSON.stringify(sshCalls()),
  )
})

test('--ssh-timeout-ms overrides the default end to end', t => {
  const { runCli, sshCalls } = fixture(t)
  const result = runCli('--json', '--ssh-timeout-ms', '4000')
  assert.equal(result.status, 0, result.stderr)
  assert.equal(JSON.parse(result.stdout).sshTimeoutMs, 4000)
  assert.ok(
    sshCalls().every(([, opt]) => opt === 'ConnectTimeout=4'),
    JSON.stringify(sshCalls()),
  )
})

test('rejects an invalid --ssh-timeout-ms with usage', async t => {
  const { run } = fixture(t)
  const result = await run('--json', '--ssh-timeout-ms', '50')
  assert.equal(result.status, 2)
  assert.equal(result.stdout, '')
  assert.match(result.stderr, /--ssh-timeout-ms must be an integer 100\.\.999999 \(got "50"\)/)
})

test('open backlog + admissible node + zero admitted coding work: pending on tick 1, a violation on tick 2', async t => {
  const { run, ticksPath } = fixture(t, { openBacklog: 3 })
  // Report-only (no wake contract): the violation is reported, never self-healed (the drainer is not run here).
  const first = await run('--json')
  assert.equal(first.status, 0, first.stderr)
  const pending = JSON.parse(first.stdout)
  assert.equal(pending.verdict, 'WORK_CONSERVING')
  assert.equal(pending.workConservation.kind, 'violation_pending')
  assert.equal(pending.workConservation.ticks, 1)
  assert.equal(pending.codingAdmitted, 0)
  assert.equal(pending.openBacklog, 3)

  const second = await run('--json')
  assert.equal(second.status, 0, second.stderr)
  const report = JSON.parse(second.stdout)
  assert.equal(report.verdict, 'UNDERUTILIZED')
  assert.deepEqual(report.drainer, { kind: 'not_running', why: 'no drainer daemon PID file' })
  assert.deepEqual(report.anomalies, [])
  assert.deepEqual(report.workConservation, {
    kind: 'violation',
    ticks: 2,
    since: pending.workConservation.since,
  })
  assert.equal(JSON.parse(readFileSync(ticksPath, 'utf8')).violatingTicks, 2)
  const md = await run('--markdown')
  assert.equal(md.status, 0, md.stderr)
  assert.match(md.stdout, /^\*\*UNDERUTILIZED\*\*: violation for 3 tick\(s\) since /)
  assert.match(md.stdout, /CPU occupancy `wan-burst-a` 30%, `wan-burst-b` 85%, `lan-box-c` 45%\./)
})

test('admitted coding work conserves the fleet however idle the nodes are, and resets the streak', async t => {
  const { run, ticksPath } = fixture(t, { openBacklog: 3, codingLeases: 1 })
  writeFileSync(
    ticksPath,
    JSON.stringify({ schema: 'kovo.fleet-saturation-ticks/v1', violatingTicks: 5, since: 'x' }),
  )
  const result = await run('--json', '--exit-nonzero-on-underutilized')
  assert.equal(result.status, 0, result.stderr)
  const report = JSON.parse(result.stdout)
  assert.deepEqual(report.workConservation, { kind: 'conserving', reason: 'coding_admitted' })
  assert.equal(report.codingAdmitted, 1)
  assert.deepEqual(JSON.parse(readFileSync(ticksPath, 'utf8')), {
    schema: 'kovo.fleet-saturation-ticks/v1',
    violatingTicks: 0,
    since: null,
  })
})

test('no open backlog, or no node clearing the admission floor, is never a violation', async t => {
  const idle = fixture(t)
  for (let tick = 0; tick < 2; tick++) {
    const r = await idle.run('--json', '--exit-nonzero-on-underutilized')
    assert.equal(r.status, 0, r.stderr)
    assert.deepEqual(JSON.parse(r.stdout).workConservation, {
      kind: 'conserving',
      reason: 'no_open_backlog',
    })
  }
  const busy = fixture(t, { openBacklog: 4, headroomPct: 10 })
  for (let tick = 0; tick < 2; tick++) {
    const r = await busy.run('--json', '--exit-nonzero-on-underutilized')
    assert.equal(r.status, 0, r.stderr)
    const report = JSON.parse(r.stdout)
    assert.deepEqual(report.admissibleNodes, [])
    assert.deepEqual(report.workConservation, { kind: 'conserving', reason: 'no_admissible_node' })
  }
})

test('fails closed on an unreadable tick streak instead of resetting it', async t => {
  const { run, ticksPath } = fixture(t, { openBacklog: 1 })
  writeFileSync(ticksPath, JSON.stringify({ schema: 'other', violatingTicks: 1 }))
  const result = await run('--json')
  assert.equal(result.status, 1)
  assert.equal(result.stdout, '')
  assert.match(result.stderr, /fleet-saturation-ticks\.json has an unexpected schema/)
})

const HOUR_MS = 3_600_000
const ago = (hours: number) => new Date(Date.now() - hours * HOUR_MS).toISOString()
/** A throwaway `main` whose first-parent commits carry the given subjects at the given ages (oldest first). */
function syntheticMain(dir: string, commits: readonly [subject: string, hoursAgo: number][]) {
  const git = (args: string[], date?: string) => {
    const r = spawnSync('git', ['-C', dir, ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...(date ? { GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date } : {}) },
    })
    assert.equal(r.status, 0, r.stderr)
  }
  git(['init', '--quiet', '--initial-branch=main'])
  for (const [subject, hours] of commits)
    git(
      ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid', 'commit'].concat([
        '--quiet',
        '--allow-empty',
        '-m',
        subject,
      ]),
      ago(hours),
    )
  return join(dir, '.git')
}
function recallRow(id: string, status: string, createdHoursAgo: number): string {
  const row = JSON.parse(backlogLine(id, status)) as Record<string, unknown>
  const createdAt = ago(createdHoursAgo)
  return JSON.stringify({
    ...row,
    track: 'recall',
    priority: 'p0',
    createdAt,
    updatedAt: createdAt,
  })
}

test('Recall-First SLO: stalled recall merges and a stale canary alarm in stdout and last.md, fresh is silent', async t => {
  const repo = mkdtempSync(join(tmpdir(), 'fleet-saturation-main-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const gitDir = syntheticMain(repo, [
    ['Merge agents/recall-landed (merge batch)', 8],
    ['Merge agents/hygiene-refactor (merge batch)', 1],
  ])
  const { dir, run } = fixture(t, { env: { GIT_DIR: gitDir } })
  const backlog = [recallRow('recall-landed', 'done', 20), recallRow('recall-open', 'open', 10)]
  writeFileSync(join(dir, 'coord-backlog.jsonl'), `${backlog.join('\n')}\n`)
  const snapshot = join(dir, 'recall-funnel-latest.json')
  writeFileSync(snapshot, JSON.stringify({ generatedAt: ago(13) }))

  const lastMdPath = join(dir, 'runs', 'fleet-saturation', 'last.md')
  const stalled = await run('--json', '--report-file', lastMdPath)
  assert.equal(stalled.status, 0, stalled.stderr)
  const slo = JSON.parse(stalled.stdout).recallSlo
  assert.equal(slo.verdict, 'STALLED')
  assert.equal(slo.outstandingRecall, 1)
  assert.deepEqual(
    slo.alarms.map((alarm: { kind: string; hours: number }) => [
      alarm.kind,
      Math.round(alarm.hours),
    ]),
    [
      ['RECALL_MERGE_STALL', 8],
      ['CANARY_STALE', 13],
    ],
  )
  const lastMd = readFileSync(lastMdPath, 'utf8')
  assert.ok(
    lastMd.includes('Recall-First SLO **STALLED**: RECALL_MERGE_STALL (1 P0 recall row(s)'),
    lastMd,
  )
  assert.ok(lastMd.includes('@coordinator should dispatch the open P0 recall rows now'), lastMd)
  assert.ok(lastMd.includes('@foundry-warm-farm-ops should re-score Canary-10'), lastMd)

  // The open row lands and Canary-10 re-scores the new head: the SLO is back on track.
  syntheticMain(repo, [['Merge agents/recall-open (merge batch)', 0.5]])
  writeFileSync(snapshot, JSON.stringify({ generatedAt: ago(0.1) }))
  const fresh = await run('--markdown', '--report-file', lastMdPath)
  assert.equal(fresh.status, 0, fresh.stderr)
  assert.ok(
    fresh.stdout.includes('Recall-First SLO **ON_TRACK**: 1 P0 recall row(s) outstanding'),
    fresh.stdout,
  )
  assert.equal(readFileSync(lastMdPath, 'utf8'), fresh.stdout)
})

test('Recall-First SLO fails closed on an unreadable Canary-10 snapshot', async t => {
  const { dir, run } = fixture(t)
  writeFileSync(join(dir, 'recall-funnel-latest.json'), JSON.stringify({ generatedAt: 'soon' }))
  const result = await run('--json')
  assert.equal(result.status, 1)
  assert.equal(result.stdout, '')
  assert.match(result.stderr, /recall-funnel-latest\.json generatedAt: invalid timestamp "soon"/)
})
