/**
 * run-batch pool admission, end to end through the REAL scripts/run-batch.mjs process (and the real
 * kovo-dispatch `--mode ops` plan it consumes). Only the wire boundary is stubbed: an `ssh` shim
 * (KOVO_SSH_BIN) answers the remote probe as saturated (0% headroom) until the test flips it to 31%.
 * Ledger + journal live in a temp KOVO_STATE_DIR; a "foreign" live lease is owned by this test process.
 *
 *  - 0 live leases on the eligible node: POOL_FLOOR admits the job at once and says so (`admitted`).
 *  - A foreign live lease blocks the floor: the batch waits, prints POOL_WAIT then POOL_REPROBE status
 *    (never silent), and admits the job within one re-probe of headroom recovering (POOL_ADMIT).
 *  - A `lightweight` job (kovo-dispatch --mode ops) is never parked behind a capacity wait (POOL_LIGHT),
 *    and its lease is still recorded in the ledger journal.
 */
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawn, spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const RUN_BATCH = join(REPO_ROOT, 'scripts', 'run-batch.mjs')
const KOVO_DISPATCH = join(REPO_ROOT, 'scripts', 'kovo-dispatch.mjs')
const NODE = 'box-t'
const GB_KB = 1024 * 1024
// `load1 load5 nproc memTotalKb memAvailKb hasClaude hasDocker hasKvm` (headless 16-core node, 15% reserve):
// load 16 leaves 0% CPU headroom; load 9.4 leaves (13.6 - 9.4) / 13.6 = 31%.
const SATURATED = `16 16 16 ${64 * GB_KB} ${32 * GB_KB} 1 0 0`
const RECOVERED = `9.4 9.4 16 ${64 * GB_KB} ${32 * GB_KB} 1 0 0`

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

function fixture(opts: { foreignLeaseOn?: string } = {}) {
  const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-rb-pool-floor-')))
  roots.push(dir)
  const bin = join(dir, 'bin')
  mkdirSync(bin)
  const ssh = join(bin, 'ssh')
  writeFileSync(
    ssh,
    `#!/bin/sh\nif [ -f "${dir}/recovered" ]; then echo "${RECOVERED}"; else echo "${SATURATED}"; fi\n`,
  )
  chmodSync(ssh, 0o755)
  const claude = join(bin, 'claude')
  writeFileSync(claude, '#!/bin/sh\nexit 0\n')
  chmodSync(claude, 0o755)
  const now = Date.now()
  const leases = opts.foreignLeaseOn
    ? [
        {
          id: 'pl-foreign-long-job',
          pid: process.pid, // a live owner that never releases during the test
          caller: 'kovo-dispatch:other-stream',
          node: opts.foreignLeaseOn,
          jobKind: 'coding-worker',
          cores: 0.5,
          ramGb: 2,
          containers: 0,
          startedAt: now - 10 * 60_000,
          renewedAt: now,
          ttlMs: 60 * 60_000,
          expiresAt: now + 60 * 60_000,
        },
      ]
    : []
  writeFileSync(
    join(dir, 'pool-leases.json'),
    JSON.stringify({ version: 2, leases, lastPlacedAt: {} }),
  )
  const env: Record<string, string> = {}
  for (const [k, v] of Object.entries(process.env))
    if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
  Object.assign(env, {
    PATH: `${bin}:${process.env.PATH ?? ''}`,
    KOVO_SSH_BIN: ssh,
    KOVO_STATE_DIR: dir,
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
    KOVO_COMPUTE_POOL: JSON.stringify([{ name: NODE, host: NODE }]),
    KOVO_POOL_OFF: '',
    CI: '',
  })
  return { dir, env, mark: join(dir, 'started') }
}

function writeJobs(dir: string, jobs: unknown[]) {
  const path = join(dir, 'jobs.json')
  writeFileSync(path, JSON.stringify(jobs))
  return path
}

type Run = {
  code: number | null
  stderr: string
  stdout: string
  waitFor: (re: RegExp) => Promise<void>
}

function runBatch(
  args: string[],
  env: Record<string, string>,
  cwd: string,
): Run & { done: Promise<void> } {
  const child = spawn(process.execPath, [RUN_BATCH, ...args], {
    cwd,
    env,
    stdio: ['ignore', 'pipe', 'pipe'],
  })
  const killer = setTimeout(() => child.kill('SIGKILL'), 10_000)
  const run = { code: null as number | null, stderr: '', stdout: '' } as Run & {
    done: Promise<void>
  }
  const watchers: Array<{ re: RegExp; resolve: () => void }> = []
  child.stdout.on('data', c => (run.stdout += c))
  child.stderr.on('data', c => {
    run.stderr += c
    for (const w of [...watchers]) if (w.re.test(run.stderr)) w.resolve()
  })
  run.waitFor = re =>
    re.test(run.stderr)
      ? Promise.resolve()
      : new Promise<void>(r => watchers.push({ re, resolve: r }))
  run.done = new Promise<void>(r =>
    child.on('close', code => {
      clearTimeout(killer)
      run.code = code
      for (const w of watchers) w.resolve()
      r()
    }),
  )
  return run
}

const markStartedAt = (mark: string) => Number(readFileSync(mark, 'utf8').trim())
const MARK_CMD = 'node -e "process.stdout.write(String(Date.now()))" > "$MARK"'

describe('run-batch pool admission (real process, ssh-shim probes)', { concurrency: true }, () => {
  it('0 live leases at 0% headroom: POOL_FLOOR admits the job immediately and says so', async () => {
    const { dir, env, mark } = fixture()
    const jobs = writeJobs(dir, [{ name: 'floor-job', cmd: 'false', remoteCmd: MARK_CMD }])
    const t0 = Date.now()
    const r = runBatch(
      [
        '--pool',
        'remote',
        '--pool-poll-sec',
        '1',
        '--jobs-file',
        jobs,
        '--log-dir',
        join(dir, 'logs'),
      ],
      {
        ...env,
        MARK: mark,
      },
      dir,
    )
    await r.done
    assert.equal(r.code, 0, r.stderr)
    assert.match(r.stderr, new RegExp(`POOL_FLOOR job=floor-job node=${NODE} headroom=0% admitted`))
    assert.doesNotMatch(r.stderr, /POOL_WAIT|POOL_REPROBE/)
    assert.ok(markStartedAt(mark) - t0 < 2000, 'started without waiting')
  })

  it('foreign live lease + saturation: waits with re-probe status, admits within one re-probe of recovery', async () => {
    const { dir, env, mark } = fixture({ foreignLeaseOn: NODE })
    const jobs = writeJobs(dir, [{ name: 'queued-job', cmd: 'false', remoteCmd: MARK_CMD }])
    const r = runBatch(
      [
        '--pool',
        'remote',
        '--pool-poll-sec',
        '1',
        '--jobs-file',
        jobs,
        '--log-dir',
        join(dir, 'logs'),
      ],
      {
        ...env,
        MARK: mark,
      },
      dir,
    )
    await r.waitFor(new RegExp(`POOL_WAIT reason=pool_saturated best=${NODE}:0% running=1`))
    await r.waitFor(/POOL_REPROBE job=queued-job probes=1 waited=\d+s reason=pool_saturated/)
    assert.equal(existsSync(mark), false, 'still queued while saturated behind a live lease')
    assert.equal(r.code, null, 'run-batch is alive and re-probing')
    const recoveredAt = Date.now()
    writeFileSync(join(dir, 'recovered'), '')
    await r.done
    assert.equal(r.code, 0, r.stderr)
    const lag = markStartedAt(mark) - recoveredAt
    assert.ok(lag < 2000, `admitted ${lag}ms after headroom recovered`)
    assert.match(
      r.stderr,
      new RegExp(`POOL_ADMIT job=queued-job node=${NODE} headroom=31% waited=\\d+s probes=\\d+`),
    )
    assert.doesNotMatch(r.stderr, /POOL_FLOOR/, 'a live foreign lease withholds the floor token')
    assert.equal(r.stderr.match(/POOL_WAIT/g)?.length, 1, 'one wait line per streak')
  })

  it('lightweight job behind a foreign lease at 0%: admitted at once, lease still journaled', async () => {
    const { dir, env, mark } = fixture({ foreignLeaseOn: NODE })
    const jobs = writeJobs(dir, [
      {
        name: 'ops-job',
        cmd: 'false',
        remoteCmd: MARK_CMD,
        kind: 'coding-worker',
        lightweight: true,
      },
    ])
    const t0 = Date.now()
    const r = runBatch(
      [
        '--pool',
        'remote',
        '--pool-poll-sec',
        '1',
        '--jobs-file',
        jobs,
        '--log-dir',
        join(dir, 'logs'),
      ],
      {
        ...env,
        MARK: mark,
      },
      dir,
    )
    await r.done
    assert.equal(r.code, 0, r.stderr)
    assert.match(
      r.stderr,
      new RegExp(
        `POOL_LIGHT job=ops-job node=${NODE} headroom=0% admitted \\(lightweight job: pool_saturated`,
      ),
    )
    assert.doesNotMatch(r.stderr, /POOL_WAIT|POOL_FLOOR/)
    assert.ok(markStartedAt(mark) - t0 < 2000, 'no capacity wait')
    const events = readFileSync(join(dir, 'pool-events.jsonl'), 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
    const placed = events.find(e => e.type === 'place' && e.jobKind === 'coding-worker')
    assert.equal(placed?.node, NODE)
    assert.equal(placed?.leased, true, 'the bypass still records a lease other placers see')
    assert.ok(
      events.some(e => e.type === 'release' && e.leaseId === placed.leaseId),
      'lease released on exit',
    )
  })

  it('kovo-dispatch --mode ops plans a lightweight run-batch job the real run-batch accepts', async () => {
    const { dir, env } = fixture()
    const repo = join(dir, 'repo')
    mkdirSync(join(repo, 'scripts'), { recursive: true })
    const git = (...a: string[]) =>
      execFileSync('git', ['-C', repo, '-c', 'user.name=t', '-c', 'user.email=t@t', ...a])
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'scripts', 'kovo-dispatch.mjs'), '// stub\n')
    git('add', '-A')
    git('commit', '-q', '-m', 'init')
    const brief = join(dir, 'brief.md')
    writeFileSync(brief, 'Report node uptime and disk headroom for the pool.\n')
    const plan = (mode: string) => {
      const p = spawnSync(
        process.execPath,
        [
          KOVO_DISPATCH,
          '--stream',
          `s-${mode}`,
          '--prompt-file',
          brief,
          '--mode',
          mode,
          '--dry-run',
        ],
        {
          cwd: repo,
          env,
          encoding: 'utf8',
        },
      )
      assert.equal(p.status, 0, p.stderr)
      return JSON.parse(p.stdout).jobs[0].runBatchJob
    }
    const ops = plan('ops')
    assert.equal(ops.lightweight, true)
    assert.equal(plan('research').lightweight, undefined, 'only ops drivers skip capacity waits')
    // Consumer side: the producer's exact job object (command swapped for a no-op) parses and runs.
    const jobs = writeJobs(dir, [{ ...ops, cmd: 'true' }])
    const r = runBatch(
      ['--pool', 'off', '--jobs-file', jobs, '--log-dir', join(dir, 'logs')],
      env,
      dir,
    )
    await r.done
    assert.equal(r.code, 0, r.stderr)
  })
})
