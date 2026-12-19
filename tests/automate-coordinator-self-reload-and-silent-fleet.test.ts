/**
 * AUTOMATE-COORDINATOR a + b, real processes end to end: the coord-backlog-drainer daemon reloads itself onto newer
 * drainer code on the main ref (once per code version, never in a loop), and the hourly fleet-saturation-check wake
 * contract heals an idle fleet silently, waking @coordinator only on RECALL_MERGE_STALL, DRAINER_DEAD or DAG_BLOCKED
 * (CANARY_STALE routes to @foundry-warm-farm-ops). The ssh / flock shims on PATH and the scheduler's fixed probes are
 * the only stubs; each hourly check tick runs in-process (helpers/fleet-check-deps.ts) beside the real drainer processes.
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import type { ChildProcess } from 'node:child_process'
import {
  appendFileSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { delimiter, join } from 'node:path'
import test from 'node:test'
import type { TestContext } from 'node:test'
import { setTimeout } from 'node:timers/promises'
import { suiteStateEnv } from '../scripts/lib/kovo-state-dir.mts'
import { spawnDisposable } from './helpers/disposable.ts'
import { fleetCheck, probeLine } from './helpers/fleet-check-deps.ts'

const ROOT = join(import.meta.dirname, '..')
const DRAINER = join(ROOT, 'scripts', 'coord-backlog-drainer.mts')
const GB_KB = 1024 * 1024
const HOUR_MS = 3_600_000
const ago = (hours: number) => new Date(Date.now() - hours * HOUR_MS).toISOString()
const RELOADED = /\[coord-backlog-drainer\] DRAINER_CODE_RELOADED ([0-9a-f]{12}) -> ([0-9a-f]{12})/g
const RELOAD_FAILED = /\[coord-backlog-drainer\] DRAINER_RELOAD_FAILED [0-9a-f]{12} /g

/** The host env minus every KOVO_ / GIT_ override, so only the fixture's state and repo are ever read. */
const hermeticEnv = () =>
  Object.fromEntries(
    Object.entries(process.env).filter(
      ([key]) => !key.startsWith('KOVO_') && !key.startsWith('GIT_'),
    ),
  ) as Record<string, string>

const pidAlive = (pid: number) => spawnSync('kill', ['-0', String(pid)]).status === 0

async function until(done: () => boolean, child: ChildProcess | null, why: () => string) {
  while (!done() && (child === null || (child.exitCode === null && child.signalCode === null)))
    await setTimeout(15)
  assert.ok(done(), why())
}

/** A daemon's piped stdio: `--json` events (stdout) and stderr, read as they arrive. */
function watchDaemon(child: ChildProcess) {
  const io = { events: [] as { status: string; reason?: string }[], stderr: '' }
  let partial = ''
  child.stderr?.setEncoding('utf8').on('data', chunk => {
    io.stderr += chunk
  })
  child.stdout?.setEncoding('utf8').on('data', chunk => {
    const lines = (partial + chunk).split('\n')
    partial = lines.pop() ?? ''
    for (const line of lines) if (line) io.events.push(JSON.parse(line))
  })
  return io
}

/**
 * A throwaway checkout of the drainer: a real copy of `scripts/` (so the daemon's repo dir is this one) beside
 * links to the rest of the tree, with the drainer code committed on `main` and `origin/main`.
 */
function drainerCheckout(t: TestContext) {
  const repo = mkdtempSync(join(tmpdir(), 'drainer-reload-repo-'))
  const state = mkdtempSync(join(tmpdir(), 'drainer-reload-state-'))
  t.after(() => {
    rmSync(repo, { recursive: true, force: true })
    rmSync(state, { recursive: true, force: true })
  })
  cpSync(join(ROOT, 'scripts'), join(repo, 'scripts'), {
    recursive: true,
    filter: source => !source.endsWith('node_modules'),
  })
  for (const entry of ['src', 'node_modules', 'package.json'])
    symlinkSync(join(ROOT, entry), join(repo, entry))
  const git = (...args: string[]) => {
    const r = spawnSync('git', ['-C', repo, ...args], { encoding: 'utf8', env: hermeticEnv() })
    assert.equal(r.status, 0, r.stderr)
  }
  const drainerCode = [
    'scripts/coord-backlog-drainer.mts',
    ...readdirSync(join(repo, 'scripts', 'lib'))
      .filter(name => name.startsWith('coord-backlog-drainer') && name.endsWith('.mts'))
      .map(name => `scripts/lib/${name}`),
  ]
  const commitToOrigin = (message: string) => {
    git('add', '--', ...drainerCode)
    git(
      '-c',
      'user.name=fixture',
      '-c',
      'user.email=fixture@example.invalid',
      'commit',
      '-qm',
      message,
    )
    git('update-ref', 'refs/remotes/origin/main', 'HEAD')
  }
  git('init', '-q', '--initial-branch=main')
  commitToOrigin('drainer code')

  const bin = join(state, 'bin')
  mkdirSync(bin)
  const probe = `echo "0.1 0.1 16 ${64 * GB_KB} ${56 * GB_KB} 1 1"`
  writeFileSync(join(bin, 'ssh'), `#!/bin/sh\n${probe}\n`, { mode: 0o700 })
  writeFileSync(join(state, 'coord-backlog.jsonl'), '')
  const env = {
    ...hermeticEnv(),
    ...suiteStateEnv(state),
    PATH: `${bin}${delimiter}${process.env.PATH}`,
    HOME: state,
    TMPDIR: state,
    KOVO_TMPDIR: state,
    KOVO_POOL_LEASES_PATH: join(state, 'pool-leases.json'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: 'kovo-worker-1', host: 'reload-fixture' }]),
    KOVO_WARM_FARM_AUTO_PAUSE: '0',
  }
  const pidFile = join(state, 'coord-backlog-drainer.pid')
  return {
    pidFile,
    /** Land a drainer change on `main` / `origin/main` (the checkout fast-forwarded, as the merge train does). */
    land: (append: string) => {
      appendFileSync(join(repo, 'scripts', 'lib', 'coord-backlog-drainer-capacity.mts'), append)
      commitToOrigin('drainer change')
    },
    start: () => {
      const { child } = spawnDisposable(
        t,
        process.execPath,
        [
          join(repo, 'scripts', 'coord-backlog-drainer.mts'),
          '--daemon',
          '--interval',
          '3600',
          '--json',
        ],
        { env },
      )
      // A successor inherits the daemon's stdio and outlives it: stop it with the fixture.
      t.after(() => {
        const pid = existsSync(pidFile) ? Number(readFileSync(pidFile, 'utf8')) : 0
        if (pid > 0 && pid !== child.pid) spawnSync('kill', ['-9', String(pid)])
      })
      return { child, io: watchDaemon(child) }
    },
  }
}

test(
  'drainer daemon: a landed drainer change reloads exactly once onto the new code',
  { timeout: 20_000 },
  async t => {
    const { pidFile, land, start } = drainerCheckout(t)
    const { child, io } = start()
    const exited = new Promise<number | null>(done => child.once('exit', code => done(code)))
    const ticks = () => io.events.filter(event => event.status === 'blocked').length
    await until(
      () => ticks() === 1 && existsSync(pidFile),
      child,
      () => io.stderr,
    )
    assert.equal(readFileSync(pidFile, 'utf8').trim(), String(child.pid))
    assert.doesNotMatch(
      io.stderr,
      /DRAINER_CODE_RELOADED|DRAINER_RELOAD_HELD/,
      'main == loaded code',
    )

    land('\n// reload fixture: a landed drainer change\n')
    assert.equal(child.kill('SIGUSR1'), true)
    // The successor publishes its PID once it holds the lock; the reloaded-from daemon then drains out (code 0).
    assert.equal(await exited, 0, io.stderr)
    const successor = Number(readFileSync(pidFile, 'utf8'))
    assert.notEqual(successor, child.pid)
    assert.ok(pidAlive(successor), 'the successor keeps draining')
    const reloads = [...io.stderr.matchAll(RELOADED)]
    assert.equal(reloads.length, 1, io.stderr)
    assert.notEqual(reloads[0]![1], reloads[0]![2])

    // The successor runs the landed code: its own ticks see main == loaded code and never reload again.
    // Its SIGUSR1 handler is installed before it publishes the PID, so this wake always yields a fresh tick.
    const before = ticks()
    process.kill(successor, 'SIGUSR1')
    await until(
      () => ticks() > before,
      null,
      () => io.stderr,
    )
    assert.equal([...io.stderr.matchAll(RELOADED)].length, 1, io.stderr)
    process.kill(successor, 'SIGTERM')
    await until(
      () => !pidAlive(successor),
      null,
      () => io.stderr,
    )
    assert.equal(existsSync(pidFile), false, 'the successor removes its own PID file')
  },
)

test(
  'drainer daemon: a reload whose code dies before taking the lock is handed back and never retried',
  { timeout: 20_000 },
  async t => {
    const { pidFile, land, start } = drainerCheckout(t)
    const { child, io } = start()
    const exited = new Promise<number | null>(done => child.once('exit', code => done(code)))
    const ticks = () => io.events.filter(event => event.status === 'blocked').length
    await until(
      () => ticks() === 1 && existsSync(pidFile),
      child,
      () => io.stderr,
    )

    land("\nthrow new Error('broken reload fixture')\n")
    for (let wake = 1; wake <= 3; wake++) {
      assert.equal(child.kill('SIGUSR1'), true)
      await until(
        () => ticks() === 1 + wake,
        child,
        () => io.stderr,
      )
    }
    assert.match(io.stderr, /broken reload fixture/)
    assert.equal([...io.stderr.matchAll(RELOADED)].length, 1, io.stderr)
    assert.equal([...io.stderr.matchAll(RELOAD_FAILED)].length, 1, io.stderr)
    assert.equal(
      readFileSync(pidFile, 'utf8').trim(),
      String(child.pid),
      'the old daemon kept the lock',
    )

    assert.equal(child.kill('SIGTERM'), true)
    assert.equal(await exited, 1, 'a failed reload is surfaced in the exit code')
    assert.equal(existsSync(pidFile), false)
  },
)

type Fleet = { openBacklog?: number; codingLeases?: number; dagSkipped?: number; red?: boolean }

/** The hourly check's world: a registered idle remote (ssh shim + fixed scheduler probe) and coord-backlog rows. */
function fleet(t: TestContext, work: Fleet = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'silent-fleet-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const json = (file: string, value: unknown) => {
    mkdirSync(join(dir, file, '..'), { recursive: true })
    writeFileSync(join(dir, file), JSON.stringify(value))
  }
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  writeFileSync(
    join(bin, 'ssh'),
    `#!/bin/sh\ncase "$6" in\n  idle-remote) printf '%s\\n' '20 0 100 104857600 104857600 1 0' ;;\n  *) exit 255 ;;\nesac\n`,
    { mode: 0o700 },
  )
  json('compute-pool.json', [{ name: 'idle-remote', reserveCoresRatio: 0, reserveRamGb: 0 }])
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
  const skipped = Array.from({ length: work.dagSkipped ?? 0 }, (_, i) => ({
    id: `n${i}`,
    status: 'skipped-upstream-failed',
  }))
  // A well-formed live DAG run (the drainer's own DAG reader is stricter than the fleet snapshot's).
  json('dag-runs/live/meta.json', {
    version: 1,
    runId: 'live',
    pid: process.pid,
    repo: ROOT,
    ownerRoom: null,
    closed: false,
    appendDeadlineTs: null,
    nodes: skipped,
  })
  json('recall-funnel-latest.json', { generatedAt: new Date(now).toISOString() })
  const row = (id: string, fields: object = {}) =>
    JSON.stringify({
      id,
      status: 'open',
      source: 'fixture',
      track: 'ops',
      priority: 'p2',
      urgency: 'pull',
      files: ['scripts/example.mts'],
      summary: 'Maintain the fixture',
      createdAt: ago(1),
      updatedAt: ago(1),
      ...fields,
    })
  const rows = Array.from({ length: work.openBacklog ?? 0 }, (_, i) => row(`open-${i}`))
  writeFileSync(join(dir, 'coord-backlog.jsonl'), rows.map(line => `${line}\n`).join(''))
  // Red main: a drain pass (daemon or self-heal) plans nothing and dispatches nothing in a test.
  if (work.red !== false) writeFileSync(join(dir, 'main-red.lock'), 'reason=hermetic test\n')

  const env = {
    ...hermeticEnv(),
    PATH: [bin, process.env.PATH].join(delimiter),
    HOME: dir,
    TMPDIR: dir,
    KOVO_TMPDIR: dir,
    KOVO_STATE_DIR: dir,
    KOVO_GATE_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_OFF: '1',
    KOVO_WARM_FARM_AUTO_PAUSE: '0',
  }
  const lastMd = join(dir, 'runs', 'fleet-saturation', 'last.md')
  return {
    dir,
    bin,
    env,
    lastMd,
    row,
    /** One hourly tick under the wake contract (or report-only with `wake: false`). */
    check: async (extra: Record<string, string> = {}, wake = true) => {
      const args = [
        '--json',
        '--report-file',
        lastMd,
        ...(wake ? ['--exit-nonzero-on-underutilized'] : []),
      ]
      const r = await fleetCheck({ ...env, ...extra }, { 'idle-remote': probeLine(80) }).run(
        ...args,
      )
      return {
        status: r.status,
        stderr: r.stderr,
        report: r.status === 1 ? null : JSON.parse(r.stdout),
      }
    },
  }
}

test('fleet check: an idle fleet with a live drainer daemon is silent (exit 0) and still writes last.md', async t => {
  const f = fleet(t, { openBacklog: 2 })
  const { child } = spawnDisposable(
    t,
    process.execPath,
    [DRAINER, '--daemon', '--interval', '3600', '--json'],
    {
      env: f.env,
    },
  )
  const io = watchDaemon(child)
  const pidFile = join(f.dir, 'coord-backlog-drainer.pid')
  await until(
    () => existsSync(pidFile) && io.events.some(event => event.reason === 'red-lock'),
    child,
    () => io.stderr,
  )
  for (const tick of ['violation_pending', 'violation']) {
    const { status, stderr, report } = await f.check()
    assert.equal(status, 0, stderr)
    assert.equal(report.workConservation.kind, tick)
    assert.deepEqual(report.drainer, { kind: 'alive', pid: child.pid })
    assert.deepEqual(report.anomalies, [])
  }
  const md = readFileSync(f.lastMd, 'utf8')
  assert.match(md, /^\*\*UNDERUTILIZED\*\*: violation for 2 tick\(s\)/)
  assert.ok(md.includes(`Drainer daemon PID ${child.pid} is draining the idle fleet.`), md)
  assert.ok(md.includes('No anomaly: no @coordinator wake.'), md)
})

test('fleet check: no drainer daemon -> one real --once self-heal drain pass, then exit 0 silently', async t => {
  const f = fleet(t, { openBacklog: 2 })
  // A stale PID file (a daemon that died) is not a live drainer.
  const dead = spawnSync(process.execPath, ['-e', 'process.stdout.write(String(process.pid))'], {
    encoding: 'utf8',
  })
  writeFileSync(join(f.dir, 'coord-backlog-drainer.pid'), `${dead.stdout}\n`)
  const { status, stderr, report } = await f.check()
  assert.equal(status, 0, stderr)
  const events = join(f.dir, 'fleet-saturation-self-heal.jsonl')
  assert.deepEqual(report.drainer, {
    kind: 'self_healed',
    why: `drainer daemon PID ${dead.stdout} is not running`,
    pass: 'completed',
    log: events,
  })
  assert.deepEqual(report.anomalies, [])
  // The drain pass really ran: the drainer's own --json event names the red main it stopped at.
  assert.deepEqual(JSON.parse(readFileSync(events, 'utf8')), {
    status: 'blocked',
    reason: 'red-lock',
  })
  assert.ok(readFileSync(f.lastMd, 'utf8').includes('Self-healed: drainer daemon PID'))
})

test('fleet check: DRAINER_DEAD (no daemon, the self-heal pass fails) wakes with exit 10', async t => {
  const f = fleet(t, { openBacklog: 2 })
  // The drainer's lock primitive fails: the self-heal pass exits 1 before draining anything.
  writeFileSync(join(f.bin, 'flock'), '#!/bin/sh\necho "flock: fixture fault" >&2\nexit 1\n', {
    mode: 0o700,
  })
  const { status, stderr, report } = await f.check()
  assert.equal(status, 10, stderr)
  assert.equal(report.drainer.kind, 'dead')
  assert.equal(report.drainer.why, 'no drainer daemon PID file')
  assert.match(report.drainer.detail, /coord-backlog-drainer --once: exited 1 without a verdict/)
  assert.deepEqual(report.anomalies, ['DRAINER_DEAD'])
  assert.match(readFileSync(join(f.dir, 'fleet-saturation-self-heal.log'), 'utf8'), /fixture fault/)
  assert.ok(readFileSync(f.lastMd, 'utf8').includes('Wake @coordinator: DRAINER_DEAD.'))
})

test('fleet check: DAG_BLOCKED (skipped-upstream-failed nodes in a live DAG) wakes with exit 10', async t => {
  const f = fleet(t, { dagSkipped: 2 })
  const { status, stderr, report } = await f.check()
  assert.equal(status, 10, stderr)
  assert.equal(report.skippedUpstreamFailed, 2)
  assert.deepEqual(report.drainer, { kind: 'not_needed' })
  assert.deepEqual(report.anomalies, ['DAG_BLOCKED'])
})

test('fleet check: RECALL_MERGE_STALL wakes with exit 10, CANARY_STALE routes to Foundry; report-only never wakes', async t => {
  const f = fleet(t, { codingLeases: 1 })
  const repo = mkdtempSync(join(tmpdir(), 'silent-fleet-main-'))
  t.after(() => rmSync(repo, { recursive: true, force: true }))
  const git = (args: string[], date?: string) => {
    const r = spawnSync('git', ['-C', repo, ...args], {
      encoding: 'utf8',
      env: {
        ...hermeticEnv(),
        ...(date ? { GIT_AUTHOR_DATE: date, GIT_COMMITTER_DATE: date } : {}),
      },
    })
    assert.equal(r.status, 0, r.stderr)
  }
  git(['init', '--quiet', '--initial-branch=main'])
  const identity = ['-c', 'user.name=fixture', '-c', 'user.email=fixture@example.invalid']
  git(
    [...identity, 'commit', '--quiet', '--allow-empty', '-m', 'Merge agents/hygiene (merge batch)'],
    ago(2),
  )
  const created = ago(8)
  const recall = f.row('recall-open', {
    track: 'recall',
    priority: 'p0',
    createdAt: created,
    updatedAt: created,
  })
  writeFileSync(join(f.dir, 'coord-backlog.jsonl'), `${recall}\n`)
  writeFileSync(join(f.dir, 'recall-funnel-latest.json'), JSON.stringify({ generatedAt: ago(13) }))
  const gitDir = { GIT_DIR: join(repo, '.git') }

  const woken = await f.check(gitDir)
  assert.equal(woken.status, 10, woken.stderr)
  assert.deepEqual(woken.report.anomalies, ['RECALL_MERGE_STALL', 'CANARY_STALE'])
  assert.deepEqual(woken.report.drainer, { kind: 'not_needed' })
  // CANARY_STALE is Foundry-owned: routed to @foundry-warm-farm-ops beside the coordinator wake.
  assert.deepEqual(woken.report.wakeRooms, ['@coordinator', '@foundry-warm-farm-ops'])
  assert.ok(
    readFileSync(f.lastMd, 'utf8').includes(
      'Wake @coordinator: RECALL_MERGE_STALL. Route to @foundry-warm-farm-ops: CANARY_STALE.',
    ),
  )

  const reportOnly = await f.check(gitDir, false)
  assert.equal(reportOnly.status, 0, reportOnly.stderr)
  assert.deepEqual(reportOnly.report.anomalies, ['RECALL_MERGE_STALL', 'CANARY_STALE'])
})
