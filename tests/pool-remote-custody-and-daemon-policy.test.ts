/**
 * Pool remote-run custody + daemon admission parity (scripts/pool-scheduler.mjs, scripts/pool-daemon.mjs):
 *  - runRemoteJob: a failed out.bundle pull-back is retried once, then the remote temp dir (the ONLY copy of the
 *    job's commits) is kept and its path returned; a recovered retry removes it.
 *  - the remote 0700 temp dir never leaks on bundle_failed or a rescue signal before the job streams.
 *  - pool-daemon places under the SAME policy as `pick` (jobKind tiers, no forced 0.15 floor).
 *  - pickWithLeases only maps coded ledger I/O errors to a wait; `--lease-ttl-ms` is gone.
 * Hermetic: ssh/scp PATH shims run the "remote" side on a loopback temp HOME.
 */
import { after, describe, it, type TestContext } from 'node:test'
import assert from 'node:assert/strict'
import { execFileSync, spawnSync } from 'node:child_process'
import { EventEmitter } from 'node:events'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { probeFixture } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHED = join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')
const DAEMON = join(REPO_ROOT, 'scripts', 'pool-daemon.mjs')
const pool = (await import(pathToFileURL(SCHED).href)) as Record<string, any>
const leases = (await import(
  pathToFileURL(join(REPO_ROOT, 'scripts', 'lib', 'pool-leases.mjs')).href
)) as Record<string, any>

const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})
function tmp(): string {
  const d = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-pool-custody-')))
  roots.push(d)
  return d
}
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-C', cwd, '-c', 'user.name=t', '-c', 'user.email=t@t', ...args], {
    encoding: 'utf8',
  }).trim()

/** Local repo + a clone at <remoteHome>/guardian-lab/repo; the remote side's temp root is <remoteHome>/rtmp. */
function initRepos() {
  const localRepo = tmp()
  const remoteHome = tmp()
  git(localRepo, 'init', '-q', '-b', 'main')
  git(localRepo, 'config', 'core.hooksPath', '/dev/null')
  writeFileSync(join(localRepo, 'README.md'), 'x\n')
  git(localRepo, 'add', '-A')
  git(localRepo, 'commit', '-q', '-m', 'init')
  mkdirSync(join(remoteHome, 'guardian-lab'), { recursive: true })
  execFileSync('git', ['clone', '-q', localRepo, join(remoteHome, 'guardian-lab', 'repo')])
  return { localRepo, remoteHome, remoteTmpRoot: join(remoteHome, 'rtmp') }
}

/**
 * ssh shim: runs the script locally with HOME=<remoteHome> and the remote temp root pinned (pool probes come from
 * KOVO_POOL_PROBE_FIXTURE, never this shim). scp shim: `host:path` copy whose pull of an out.bundle fails `pullFails` times first.
 */
function shims(remoteHome: string, { pullFails = 0 } = {}) {
  const bin = tmp()
  const counter = join(bin, 'pull-fails')
  writeFileSync(counter, String(pullFails))
  const argLoop =
    'while [ $# -gt 0 ]; do case "$1" in -o) shift 2 ;; --) shift; break ;; -*) shift ;; *) break ;; esac; done'
  const ssh = join(bin, 'ssh')
  const scp = join(bin, 'scp')
  const remoteEnv = `HOME=${JSON.stringify(remoteHome)} KOVO_TMPDIR=${JSON.stringify(join(remoteHome, 'rtmp'))}`
  writeFileSync(ssh, `#!/usr/bin/env bash\n${argLoop}\nshift\n${remoteEnv} exec /bin/sh -c "$*"\n`)
  writeFileSync(
    scp,
    `#!/usr/bin/env bash\n${argLoop}\n` +
      `n=$(cat ${JSON.stringify(counter)})\n` +
      `case "$1" in *out.bundle) if [ "$n" -gt 0 ]; then echo $((n - 1)) > ${JSON.stringify(counter)}; ` +
      `echo "scp: connection reset" >&2; exit 1; fi ;; esac\n` +
      'cp "${1#*:}" "${2#*:}"\n',
  )
  chmodSync(ssh, 0o755)
  chmodSync(scp, 0o755)
  return { sshBin: ssh, scpBin: scp }
}

const remoteTmpDirs = (root: string) =>
  existsSync(root) ? readdirSync(root).filter(n => n.startsWith('kovo-remote-')) : []

function runJob(localRepo: string, remoteHome: string, deps: Record<string, unknown>) {
  let err = ''
  const res = pool.runRemoteJob({
    host: 'kovo-worker-1',
    cmd: 'echo done > a.txt; git add a.txt; git -c user.name=t -c user.email=t@t commit -qm "feat: remote work"',
    repoDir: localRepo,
    remoteRepoDir: '~/guardian-lab/repo',
    branch: 'agents/custody',
    env: { ...process.env, KOVO_TMPDIR: tmp() },
    stdout: { write: () => true },
    stderr: { write: (c: string | Buffer) => ((err += String(c)), true) },
    deps: { runId: 'custody-run', ...deps },
  })
  return res.then((r: Record<string, any>) => ({ res: r, err }))
}

describe('runRemoteJob out.bundle custody', () => {
  it('keeps the remote out.bundle when the pull-back fails twice and returns its path for recovery', async () => {
    const { localRepo, remoteHome, remoteTmpRoot } = initRepos()
    const { res, err } = await runJob(localRepo, remoteHome, shims(remoteHome, { pullFails: 2 }))
    assert.deepEqual(
      [res.ok, res.exitCode, res.reason],
      [false, 76, 'pull_bundle_failed'], // job ran: result kept, never the retryable 75
      JSON.stringify(res),
    )
    assert.match(err, /pull-back scp attempt 1\/2 failed/)
    assert.match(err, /pull-back scp attempt 2\/2 failed/)
    assert.match(err, /REMOTE_BUNDLE_KEPT kovo-worker-1:/)
    const m = /^kovo-worker-1:(\/.+\/out\.bundle)$/.exec(res.remoteBundle)
    assert.ok(m, `remoteBundle: ${res.remoteBundle}`)
    assert.ok(existsSync(m[1]), 'the remote temp dir (only copy of the commits) was NOT removed')
    git(localRepo, 'fetch', '-q', m[1], '+refs/kovo-out/custody-run:refs/heads/recovered')
    assert.equal(git(localRepo, 'log', '-1', '--format=%s', 'recovered'), 'feat: remote work')
    assert.equal(remoteTmpDirs(remoteTmpRoot).length, 1)
  })

  it('retries a single failed pull-back, lands the branch, then removes the remote temp dir', async () => {
    const { localRepo, remoteHome, remoteTmpRoot } = initRepos()
    const { res, err } = await runJob(localRepo, remoteHome, shims(remoteHome, { pullFails: 1 }))
    assert.deepEqual(
      [res.ok, res.reason, res.resultBranch],
      [true, 'pass', 'agents/custody'],
      JSON.stringify(res),
    )
    assert.match(err, /pull-back scp attempt 1\/2 failed/)
    assert.equal(git(localRepo, 'log', '-1', '--format=%s', 'agents/custody'), 'feat: remote work')
    assert.equal(res.remoteBundle, undefined)
    assert.deepEqual(remoteTmpDirs(remoteTmpRoot), [])
  })

  it('removes the remote temp dir on a rescue signal that lands before the job streams', async () => {
    const { localRepo, remoteHome, remoteTmpRoot } = initRepos()
    const signals = new EventEmitter()
    signals.on(
      'newListener',
      ev => ev === 'SIGTERM' && queueMicrotask(() => signals.emit('SIGTERM')),
    )
    const { res } = await runJob(localRepo, remoteHome, {
      ...shims(remoteHome),
      signalTarget: signals,
    })
    assert.deepEqual(
      [res.ok, res.exitCode, res.reason],
      [false, 143, 'job_failed'],
      JSON.stringify(res),
    )
    assert.deepEqual(
      remoteTmpDirs(remoteTmpRoot),
      [],
      'pre-stream exit removes the preflight temp dir',
    )
  })
})

describe('runRemoteGate remote temp dir custody', () => {
  it('removes the preflight temp dir on bundle_failed (sha unknown locally)', async () => {
    const { localRepo, remoteHome, remoteTmpRoot } = initRepos()
    const res = await pool.runRemoteGate({
      host: 'kovo-worker-1',
      repoDir: localRepo,
      remoteRepoDir: '~/guardian-lab/repo',
      sha: 'deadbeef'.repeat(5),
      gateCmd: 'true',
      env: { ...process.env, KOVO_TMPDIR: tmp() },
      stdout: { write: () => true },
      stderr: { write: () => true },
      deps: shims(remoteHome),
    })
    assert.deepEqual([res.ok, res.reason], [false, 'bundle_failed'], JSON.stringify(res))
    assert.ok(existsSync(remoteTmpRoot), 'preflight created the remote temp root')
    assert.deepEqual(remoteTmpDirs(remoteTmpRoot), [])
  })
})

const GB = 1024 * 1024
/** load 22 / 32 cores headless: ~19% effective headroom, between the old 0.15 daemon floor and the 0.22 tier. */
const PROBE_LINE = `22.00 22.00 32 ${92 * GB} ${80 * GB} 1 1 1 0`

/** The real daemon CLI on an ephemeral port (`--port 0`); its process group is torn down after the test. */
async function startDaemonProcess(t: TestContext, env: NodeJS.ProcessEnv) {
  const { child } = spawnDisposable(t, process.execPath, [DAEMON, '--port', '0'], {
    env,
    stdio: ['ignore', 'ignore', 'pipe'],
  })
  let log = ''
  child.stderr?.on('data', c => (log += String(c)))
  const deadline = Date.now() + 4000
  let base: string | undefined
  while (!(base = /listening on (http:\/\/127\.0\.0\.1:\d+)/.exec(log)?.[1])) {
    if (child.exitCode !== null || Date.now() > deadline)
      throw new Error(`pool-daemon did not start: ${log}`)
    await new Promise(r => setTimeout(r, 25))
  }
  return base
}

describe('pool-daemon placement parity with pick', () => {
  it('a real daemon process admits by jobKind tier (no forced 0.15 floor), matching pickWithLeases', async t => {
    const dir = tmp()
    const { sshBin } = shims(tmp())
    const env = {
      ...process.env,
      KOVO_COMPUTE_POOL: 'kovo-worker-1',
      KOVO_POOL_PROBE_FIXTURE: probeFixture({ 'kovo-worker-1': PROBE_LINE }),
      KOVO_SSH_BIN: sshBin,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_POOL_EVENTS_PATH: join(dir, 'pool-events.jsonl'),
      KOVO_STATE_DIR: dir,
    }
    const base = await startDaemonProcess(t, env)
    const post = async (body: Record<string, unknown>) =>
      (
        await fetch(`${base}/lease`, {
          method: 'POST',
          body: JSON.stringify({ ...body, pid: process.pid }),
        })
      ).json()
    const status = await (await fetch(`${base}/status?fresh=1`)).json()
    const ratio = status.nodes[0].headroom.effectiveFreeRatio
    assert.ok(ratio > 0.15 && ratio < pool.STANDARD_ADMISSION_RATIO, `fixture headroom ${ratio}`)
    assert.deepEqual(
      [status.minHeadroom, status.gateMinHeadroom],
      [pool.STANDARD_ADMISSION_RATIO, pool.GATE_PRIORITY_ADMISSION_RATIO],
    )

    const coder = await post({ jobKind: 'coding-worker', caller: 'parity' })
    const pick = pool.pickWithLeases(
      status.nodes,
      { job: 'coding-worker', dryRun: true },
      { store: leases.createMemoryLeaseStore() },
    )
    assert.deepEqual([coder.action, coder.reason], [pick.decision.action, pick.decision.reason])
    assert.equal(
      coder.action,
      'wait',
      'standard-tier job refused below 22% (old daemon admitted it at 15%)',
    )

    const gate = await post({ jobKind: 'merge-gate', caller: 'parity', cores: 1, ramGb: 1 })
    assert.equal(gate.action, 'place', JSON.stringify(gate))
    const recorded = (await (await fetch(`${base}/status`)).json()).leases.find(
      (l: any) => l.leaseId === gate.leaseId,
    )
    assert.deepEqual(
      [recorded?.jobKind, recorded?.cores],
      ['merge-gate', 1],
      'per-request cost profile rides on opts.profile',
    )
  })
})

describe('pickWithLeases error classes + CLI', () => {
  const node = {
    name: 'kovo-worker-1',
    host: 'kovo-worker-1',
    local: false,
    interactive: false,
    online: true,
    load1: 0,
    load5: 0,
    nproc: 32,
    memTotalKb: 92 * GB,
    memAvailKb: 80 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: true,
  }

  it('propagates a non-I/O bug instead of reporting lease_ledger_unavailable', () => {
    const store = {
      get ledger(): never {
        throw new TypeError('ledger shape bug')
      },
    }
    assert.throws(
      () => pool.pickWithLeases([node], { job: 'tsc', leasePid: process.pid }, { store }),
      TypeError,
    )
  })

  it('maps a coded ledger I/O error to a lease_ledger_unavailable wait', () => {
    const blocker = join(tmp(), 'not-a-dir')
    writeFileSync(blocker, '')
    const r = pool.pickWithLeases(
      [node],
      { job: 'tsc', dryRun: true },
      { path: join(blocker, 'leases.json') },
    )
    assert.deepEqual(
      [r.decision.action, r.decision.reason, r.lease],
      ['wait', 'lease_ledger_unavailable', null],
    )
  })

  it('the pick CLI rejects the retired --lease-ttl-ms flag as a usage error', () => {
    const r = spawnSync(
      process.execPath,
      [SCHED, 'pick', '--job', 'tsc', '--lease-ttl-ms', '5000'],
      { encoding: 'utf8' },
    )
    assert.equal(r.status, 2, r.stderr)
    assert.match(r.stderr, /unknown option --lease-ttl-ms/)
  })
})
