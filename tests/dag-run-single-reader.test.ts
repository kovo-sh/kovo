/**
 * QA bug-hunt f20736389: every reader of `<state>/dag-runs/*` goes through the one owner-judging reader
 * (`readDagRuns` / `readDagRunDir`, scripts/lib/dag-run-dir-reap.mts). Per migrated reader: an abandoned run folder
 * (unreadable, recorded owner dead) is skipped, and a folder whose recorded owner is alive still fails closed.
 * (The backfill pass runs end to end in fleet-saturation-backfill-abandoned-dag-run.test.ts; the lease queue keeps
 * kovo-dispatch-lease-queue-abandoned-dir.test.ts.)
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import { existsSync, mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, it, test, type TestContext } from 'node:test'
import { bootIdentity, ownerAlive } from '../scripts/lib/boot-safe-lock.mts'
import { readLiveDag } from '../scripts/lib/coord-backlog-drainer-live-dag.mts'
import { readDagRunDir, readDagRuns, scanLiveDagRuns } from '../scripts/lib/dag-run-dir-reap.mts'
import { settleAndRepairRows } from '../scripts/lib/kovo-dispatch-repair-claim.mts'
import { scanCriticalPathStragglers } from '../scripts/lib/velocity-watchdog-straggler.mts'

const LINUX = existsSync('/proc/sys/kernel/random/boot_id')
const onLinux = { skip: LINUX ? false : 'needs /proc boot_id + pid start times' }

let gone: number | undefined
/** A pid that named a process a moment ago and names none now. */
const deadPid = (): number =>
  (gone ??= Number(
    spawnSync(process.execPath, ['-e', 'console.log(process.pid)'], { encoding: 'utf8' }).stdout,
  ))
const runIdOf = (pid: number, nonce = 'ab12') => `20261221T120000-${pid}-${nonce}`

function scratch(t: TestContext): string {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-dag-run-reader-')))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** `<state>/dag-runs`, created. */
function runsOf(state: string): string {
  const runs = join(state, 'dag-runs')
  mkdirSync(runs, { recursive: true })
  return runs
}

/** A run folder with no meta.json whose run id names a dead dispatcher: abandoned. */
function abandoned(runs: string): string {
  const id = runIdOf(deadPid())
  mkdirSync(join(runs, id))
  return id
}

/** A run folder with a garbled meta.json whose run id names this (live) test process: unjudgeable. */
function liveGarbled(runs: string): string {
  const id = runIdOf(process.pid, 'cd34')
  mkdirSync(join(runs, id))
  writeFileSync(join(runs, id, 'meta.json'), '{"version":1,')
  return id
}

/** A readable run of this (live) process with one node. */
function readable(
  runs: string,
  name: string,
  node: { stream: string; lease: string[]; status: string },
  over: { pid?: number; closed?: boolean } = {},
): void {
  const pid = over.pid ?? process.pid
  mkdirSync(join(runs, name), { recursive: true })
  const meta = {
    version: 1,
    runId: name,
    pid,
    owner: bootIdentity(pid),
    startTs: Date.now(),
    repo: '/r',
    ownerRoom: null,
    baseRef: 'main',
    waveTitle: 'w',
    appendDeadlineTs: null,
    closed: over.closed ?? false,
    closedTs: null,
    nodes: [{ id: 'n1', dependsOn: [], ...node }],
  }
  writeFileSync(join(runs, name, 'meta.json'), JSON.stringify(meta))
}

describe('readDagRuns: one typed entry per run folder', () => {
  it(
    'readable (owner live / dead), abandoned and unjudgeable; dot and pruned dirs are never yielded',
    onLinux,
    t => {
      const runs = runsOf(scratch(t))
      readable(runs, 'run-live', { stream: 's', lease: [], status: 'active' })
      readable(runs, 'run-dead', { stream: 's', lease: [], status: 'active' }, { pid: deadPid() })
      const lost = abandoned(runs)
      const busy = liveGarbled(runs)
      mkdirSync(join(runs, 'foreign'))
      mkdirSync(join(runs, '.20261221T120000-1-ff.init'))
      mkdirSync(join(runs, '.trash-x'))
      const got = readDagRuns(runs, ownerAlive).map(e =>
        e.kind === 'readable'
          ? `${e.name}:readable:${e.ownerLive}`
          : `${e.name}:${e.kind}:${e.source}`,
      )
      const want = [
        `${lost}:abandoned:run-id`,
        `${busy}:unjudgeable:run-id`,
        'foreign:unjudgeable:foreign-name',
        'run-dead:readable:false',
        'run-live:readable:true',
      ]
      assert.deepEqual(got, want.sort(), 'name order')
      assert.deepEqual(readDagRuns(join(runs, 'absent'), ownerAlive), [])
      assert.deepEqual(readDagRunDir(join(runs, 'pruned-mid-scan'), ownerAlive), {
        kind: 'gone',
        name: 'pruned-mid-scan',
      })
    },
  )
})

test(
  'housekeeping: an abandoned run folder holds no branch; a live-owner one keeps every branch',
  onLinux,
  t => {
    const root = scratch(t)
    const repo = join(root, 'repo')
    mkdirSync(repo)
    const git = (...args: string[]) => {
      const env = { ...process.env, GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null' }
      const at = `@${Math.floor(Date.now() / 1000) - 3 * 86_400} +0000`
      Object.assign(env, { GIT_AUTHOR_DATE: at, GIT_COMMITTER_DATE: at })
      const r = spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
        cwd: repo,
        env,
        encoding: 'utf8',
      })
      assert.equal(r.status, 0, r.stderr)
    }
    git('init', '-q', '-b', 'main')
    git('commit', '-q', '--allow-empty', '-m', 'base')
    git('update-ref', 'refs/remotes/origin/main', 'HEAD')
    git('branch', 'agents/merged-old')
    const state = join(root, 'state')
    const runs = runsOf(state)
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      KOVO_STATE_DIR: state,
      KOVO_GATE_STATE_DIR: state,
    }
    delete env.KOVO_DISPATCH_LOG_DIR
    delete env.KOVO_WORKTREES_DIR
    const script = new URL('../scripts/kovo-housekeeping.mts', import.meta.url).pathname
    const plan = () => {
      const argv = [script, '--json', '--repo', repo, '--dry-run']
      const r = spawnSync(process.execPath, argv, { env, encoding: 'utf8' })
      const report = JSON.parse(r.stdout)
      return { code: r.status, report, entry: report.branches.plan[0] }
    }

    abandoned(runs)
    const skipped = plan()
    assert.equal(skipped.code, 0, JSON.stringify(skipped.report.errors))
    assert.equal(skipped.entry.action, 'prune', JSON.stringify(skipped.entry))

    const busy = liveGarbled(runs)
    const closed = plan()
    assert.equal(closed.code, 1)
    assert.deepEqual(closed.entry.reasons, ['liveness-unknown'])
    assert.ok(
      closed.report.errors.some((e: string) => e.includes(`dag-runs/${busy}`)),
      JSON.stringify(closed.report.errors),
    )
  },
)

describe('repair-claim auto-salvage lease holders', () => {
  const MTS = 'tests/widget-shape.test.mts'
  const salvage = async (state: string) => {
    const logPath = join(state, 's-gate.log')
    writeFileSync(
      logPath,
      [
        'Fast-test summary (x): 9/10 files passed, 1 failed',
        `  FAIL ${MTS} (1 unlisted / 0 listed)`,
        '    - [unlisted] shape keeps ids',
      ].join('\n'),
    )
    const row = {
      stream: 's',
      mode: 'implement',
      model: 'opus',
      branch: 'agents/s',
      exit: 1,
      detail: 'merge-failed',
      merge: { exit: 1, status: 'GATE_FAILED', line: 'merge-train: GATE_FAILED agents/s', logPath },
    }
    const said: string[] = []
    await settleAndRepairRows([row], {
      env: { KOVO_STATE_DIR: state },
      say: l => said.push(l),
      attempts: 1,
      settle: async r => r,
      repairRow: async () => ({ repaired: 1 }),
    })
    return said
  }

  it('an abandoned run folder never refuses salvage fleet-wide', onLinux, async t => {
    const state = scratch(t)
    abandoned(runsOf(state))
    const said = await salvage(state)
    assert.ok(
      said.includes(`[kovo-dispatch] AUTO_SALVAGE_TESTS job=s files=${MTS}`),
      said.join('\n'),
    )
  })

  it(
    'a live-owner unreadable run folder refuses salvage (lease holds unreadable)',
    onLinux,
    async t => {
      const state = scratch(t)
      liveGarbled(runsOf(state))
      const said = await salvage(state)
      const refused = `[kovo-dispatch] AUTO_SALVAGE_REFUSED job=s reason=lease_holds_unreadable files=${MTS}`
      assert.ok(said.includes(refused), said.join('\n'))
    },
  )
})

describe('velocity-watchdog straggler scan', () => {
  const scan = (runs: string) =>
    scanCriticalPathStragglers({
      dagRunsDir: runs,
      registryRows: [],
      nowMs: Date.now(),
      isAlive: ownerAlive,
      stragglerThresholdMs: 60_000,
    })

  it('skips an abandoned run folder and still reads the live runs beside it', onLinux, t => {
    const runs = runsOf(scratch(t))
    abandoned(runs)
    readable(runs, 'run-live', { stream: 's', lease: [], status: 'active' })
    assert.deepEqual(scan(runs), [])
  })

  it(
    'a live-owner unreadable run folder (garbled or missing meta.json) fails the scan closed',
    onLinux,
    t => {
      const runs = runsOf(scratch(t))
      const busy = liveGarbled(runs)
      assert.throws(() => scan(runs), new RegExp(`dag run ${busy}: unreadable meta\\.json`))
      rmSync(join(runs, busy, 'meta.json'))
      assert.throws(
        () => scan(runs),
        new RegExp(`dag run ${busy}: no meta\\.json \\(owner=run-id\\)`),
      )
    },
  )
})

describe('drainer live DAG (readLiveDag; folded in from the d73a24064 drainer suite)', () => {
  const streams = (runs: string) => readLiveDag(runs).busyJobs.map(j => j.stream)
  const live = (runs: string) =>
    readable(runs, 'run-live', { stream: 'live-stream', lease: ['src/a.ts'], status: 'active' })

  it('an abandoned folder with no meta.json is skipped, never removed by the read', onLinux, t => {
    const runs = runsOf(scratch(t))
    live(runs)
    const lost = abandoned(runs)
    assert.deepEqual(readLiveDag(runs).busyJobs, [
      { pid: process.pid, stream: 'live-stream', lease: ['src/a.ts'] },
    ])
    assert.ok(existsSync(join(runs, lost)), 'the read path never removes a folder (the prune does)')
  })

  it('a garbled meta.json naming a dead owner is skipped (the recorded owner decides)', onLinux, t => {
    const runs = runsOf(scratch(t))
    live(runs)
    const id = runIdOf(process.pid, 'cc') // run-id PID alive: the recorded owner decides
    mkdirSync(join(runs, id))
    const rec = { pid: deadPid(), owner: bootIdentity(process.pid) }
    writeFileSync(join(runs, id, 'meta.json'), JSON.stringify(rec))
    assert.deepEqual(streams(runs), ['live-stream'])
  })

  it('an unreadable folder whose writer may be live fails closed', onLinux, t => {
    const runs = runsOf(scratch(t))
    const noMeta = runIdOf(process.pid, 'dd')
    mkdirSync(join(runs, noMeta))
    assert.throws(() => readLiveDag(runs), /no meta\.json \(owner=run-id\)/)
    rmSync(join(runs, noMeta), { recursive: true })
    const garbled = runIdOf(deadPid(), 'ee')
    mkdirSync(join(runs, garbled))
    const rec = { pid: process.pid, owner: bootIdentity(process.pid) }
    writeFileSync(join(runs, garbled, 'meta.json'), JSON.stringify(rec))
    assert.throws(() => readLiveDag(runs), /owner=meta\.json/)
  })

  it('an unreadable folder not named like a run id cannot be judged and fails closed', t => {
    const runs = runsOf(scratch(t))
    mkdirSync(join(runs, 'not-a-run-id'))
    assert.throws(() => readLiveDag(runs), /owner=foreign-name/)
  })
})

describe('lease-queue scan', () => {
  it('scanLiveDagRuns prunes abandoned and reports a live-owner folder unreadable', onLinux, t => {
    const runs = runsOf(scratch(t))
    const lost = abandoned(runs)
    const busy = liveGarbled(runs)
    const scan = scanLiveDagRuns(runs, ownerAlive)
    assert.deepEqual(
      scan.pruned.map(p => p.runId),
      [lost],
    )
    assert.equal(existsSync(join(runs, lost)), false)
    assert.deepEqual(
      scan.unreadable.map(u => u.runId),
      [busy],
    )
  })
})
