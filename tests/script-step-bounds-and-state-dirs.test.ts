/**
 * Ops-script hardening: bounded subprocess steps and writer-matched state dirs.
 *   - velocity-watchdog: triage sessions carry a hard wall clock + output ceiling; a failed triage backs off
 *     instead of re-dispatching on every scan interval.
 *   - oss-mirror-cache: a timed-out hydrate dies as a whole process group (git included), its orphaned temp
 *     checkout is swept by the next hydrator, and a complete mirror is served without waiting on the repo lock.
 *   - velocity-gate / single-read-diet-gate: main-red.lock is read from the gate dir (never KOVO_STATE_DIR).
 *   - sync-remote-main: a hung step settles at its wall clock, and the host lock is heartbeated per step.
 *   - sync-remote-main host lock (real process): live matching holder busy; recycled PID / other boot / dead legacy
 *     holder / stale heartbeat stolen.
 * Hermetic: temp dirs + PATH shims (git, ssh, ps), no network.
 */
import { describe, it, after } from 'node:test'
import assert from 'node:assert/strict'
import { checkPerfBudget } from './helpers/perf-budget.ts'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  utimesSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'
import { bootIdentity } from '../scripts/lib/boot-safe-lock.mts'

type Rec = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const script = (rel: string) => join(REPO_ROOT, 'scripts', rel)
const load = async (rel: string) => (await import(pathToFileURL(script(rel)).href)) as Rec
const wd = await load('velocity-watchdog.mjs')
const mirror = await load('lib/oss-mirror-cache.mjs')
const sync = await load('sync-remote-main.mjs')

/** Hang bound for cases whose shims sleep 30 s: a path that waited them out would still pass its result asserts. */
const HANG_BOUND = { timeout: 20_000 }
const roots: string[] = []
after(() => {
  for (const d of roots) {
    spawnSync('chmod', ['-R', 'u+w', d])
    rmSync(d, { recursive: true, force: true })
  }
})
const tmp = (tag: string) => {
  const d = mkdtempSync(join(tmpdir(), `step-bounds-${tag}-`))
  roots.push(d)
  return d
}
const shim = (dir: string, name: string, body: string) => {
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, name), `#!/bin/sh\n${body}\n`)
  chmodSync(join(dir, name), 0o755)
}
const pidGone = (pid: number) => {
  try {
    process.kill(pid, 0)
    return false
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === 'ESRCH'
  }
}

describe('velocity-watchdog triage bounds', () => {
  const NOW = Date.parse('2026-12-08T12:00:00Z')
  const signalScan = {
    scannedAt: new Date(NOW).toISOString(),
    inputs: {},
    signals: [{ signal: 'worker_thrash', job: 'w', code: 'x', detail: {} }],
  }

  it('passes a hard timeout + output ceiling to the triage spawn and surfaces ETIMEDOUT', () => {
    const seen: Rec[] = []
    const t = wd.runTriage(signalScan, {
      selection: { model: 'opus', fallbackReason: null },
      triageCmd: 'true',
      scratchDir: tmp('triage'),
      now: NOW,
      spawnSync: (_cmd: string, _args: string[], o: Rec) => (
        seen.push(o),
        { status: null, signal: 'SIGKILL', error: { code: 'ETIMEDOUT' }, stdout: '', stderr: '' }
      ),
    })
    assert.equal(t.verdict, null)
    assert.equal(t.error, 'triage dispatch exit=ETIMEDOUT')
    assert.equal(seen.length, 1)
    assert.equal(seen[0].timeout, wd.TRIAGE_TIMEOUT_MS)
    assert.equal(seen[0].killSignal, 'SIGKILL')
    assert.ok(seen[0].maxBuffer > 1024 * 1024, 'above the 1 MiB ENOBUFS default')
  })

  it('a failed triage is not re-dispatched until its backoff expires', () => {
    const root = tmp('wd')
    const c = {
      stateDir: join(root, 'state'),
      gitDir: join(root, 'git'),
      logDirs: [join(root, 'logs')],
      workerLogDir: join(root, 'state', 'worker-logs'),
    }
    for (const d of [c.stateDir, c.gitDir, ...c.logDirs, c.workerLogDir])
      mkdirSync(d, { recursive: true })
    const stall = (at: number) => {
      const log = join(root, 'logs', 'run-babysitter-z', 'run.log')
      mkdirSync(dirname(log), { recursive: true })
      const kv = 't=999s turns=50 prove=0 conf=0 fp=0 rej=0 exit127=0'
      writeFileSync(log, `[cell-tick] e@stall ${kv} topRej=none:0 spend=$0.10\n`)
      utimesSync(log, (at - 60_000) / 1000, (at - 60_000) / 1000)
    }
    const calls = join(root, 'triage-calls')
    const opts = { ...c, triage: true, triageCmd: `echo x >> '${calls}'; exit 1` }
    const seenMap = new Map()
    const deps = (now: number) => ({
      now,
      seen: seenMap,
      scratchDir: root,
      selection: { model: 'opus', fallbackReason: null },
    })
    const count = () =>
      existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n').length : 0
    stall(NOW)
    const first = wd.runOnce(opts, deps(NOW))
    assert.equal(first.exitCode, wd.ERROR_EXIT_CODE)
    assert.match(first.triage.error, /exit=1/)
    assert.equal(count(), 1)
    const second = wd.runOnce(opts, deps(NOW + 600_000))
    assert.equal(second.triage, null, 'inside the backoff: no new triage session')
    assert.equal(second.exitCode, wd.SIGNALS_EXIT_CODE)
    assert.equal(count(), 1)
    const later = NOW + wd.TRIAGE_RETRY_BACKOFF_MS + 1
    stall(later)
    wd.runOnce(opts, deps(later))
    assert.equal(count(), 2, 'retried once the backoff expired')
  })
})

describe('oss-mirror-cache hydrate bounds', () => {
  const SHA = 'a'.repeat(40)
  const spec = { url: 'https://example.invalid/acme/web.git', sha: SHA, slug: 'acme-web' }
  // git shim: `init` makes the dir, `fetch` hangs when HANG_PIDFILE is set, `rev-parse` echoes the target sha.
  const gitShim = (bin: string) =>
    shim(
      bin,
      'git',
      [
        '[ "$1" = init ] && { mkdir -p "$3"; exit 0; }',
        'case "$3" in',
        '  fetch) [ -n "$HANG_PIDFILE" ] && { echo $$ > "$HANG_PIDFILE"; exec sleep 30; }; exit 0;;',
        `  rev-parse) echo ${SHA};;`,
        'esac',
        'exit 0',
      ].join('\n'),
    )

  // Hang bound: the git shim and the lock holder sleep 30 s.
  it(
    'kills the whole group on timeout, sweeps the orphan temp dir, and serves complete mirrors lock-free',
    HANG_BOUND,
    async t => {
      const home = tmp('mirror')
      const bin = join(home, 'bin')
      gitShim(bin)
      const repoDir = join(home, mirror.MIRROR_ROOT_REL, spec.slug)
      const pidFile = join(home, 'git.pid')
      const env = { ...process.env, HOME: home, PATH: `${bin}:${process.env.PATH}` }
      const started = Date.now()
      const hung = await mirror.ensureMirror(spec, {
        env: { ...env, HANG_PIDFILE: pidFile },
        timeoutMs: 400,
      })
      assert.equal(hung.ok, false)
      assert.match(hung.error, /hydrate_timeout_400ms/)
      checkPerfBudget({
        file: import.meta.filename,
        name: 'mirror-hydrate-timeout',
        ms: Date.now() - started,
        budgetMs: 10_000,
      })
      const gitPid = Number(readFileSync(pidFile, 'utf8'))
      for (let i = 0; i < 50 && !pidGone(gitPid); i++) await new Promise(r => setTimeout(r, 20))
      assert.ok(pidGone(gitPid), 'the git child died with its group (no orphan holding fd 9)')
      const orphans = () => readdirSync(repoDir).filter(n => n.startsWith('.tmp-'))
      assert.equal(
        orphans().length,
        1,
        'SIGKILL skips the EXIT trap, so the temp checkout is left behind',
      )
      chmodSync(join(repoDir, orphans()[0]), 0o555)

      const ok = await mirror.ensureMirror(spec, { env })
      assert.equal(ok.ok, true, ok.error)
      assert.equal(ok.dir, join(repoDir, SHA))
      assert.deepEqual(orphans(), [], 'next hydrator (holding the lock) sweeps the orphan')

      const holder = spawnDisposable(t, 'flock', [
        join(repoDir, '.lock'),
        'sh',
        '-c',
        'echo held; sleep 30',
      ])
      await new Promise(r => holder.child.stdout?.once('data', r))
      const t0 = Date.now()
      const cached = await mirror.ensureMirror(spec, { env, timeoutMs: 5_000 })
      assert.deepEqual([cached.ok, cached.cached, cached.dir], [true, true, join(repoDir, SHA)])
      checkPerfBudget({
        file: import.meta.filename,
        name: 'cached-mirror-lock-free',
        ms: Date.now() - t0,
        budgetMs: 3_000,
      })
      await holder.killGroup()
    },
  )
})

describe('gate main-red.lock never follows KOVO_STATE_DIR', () => {
  const gateEnv = () => {
    const home = tmp('home')
    const state = tmp('state')
    const lock = join(home, '.config', 'kovo', 'main-red.lock')
    mkdirSync(dirname(lock), { recursive: true })
    writeFileSync(lock, 'gate red: tsc\n')
    const env: Rec = { ...process.env, HOME: home, KOVO_STATE_DIR: state }
    delete env.KOVO_GATE_STATE_DIR
    delete env.KOVO_DISPATCH_LOG_DIR
    delete env.KOVO_MERGE_LOG_DIR
    return { home, state, lock, env }
  }

  it('velocity-gate sees the canonical gate lock and reads worker logs from KOVO_DISPATCH_LOG_DIR', () => {
    const fx = gateEnv()
    const aged = (Date.now() - 30 * 60_000) / 1000
    utimesSync(fx.lock, aged, aged)
    const logs = join(fx.state, 'dispatch-logs')
    mkdirSync(logs)
    for (let i = 0; i < 4; i++)
      writeFileSync(join(logs, `w${i}.log`), i < 2 ? 'POOL_WAIT\n' : 'ok\n')
    const r = spawnSync(
      process.execPath,
      [
        script('velocity-gate.mjs'),
        '--json',
        '--skip-gh',
        '--timings-file',
        join(fx.state, 'none.json'),
      ],
      { encoding: 'utf8', cwd: fx.state, env: { ...fx.env, KOVO_DISPATCH_LOG_DIR: logs } },
    )
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.equal(out.metrics.red_lock_stall_min.lockHeld, true)
    assert.ok(out.tripped.some((x: Rec) => x.id === 'red_lock_stall_min'))
    assert.deepEqual(
      [out.metrics.pool_saturation_rate.sampleCount, out.metrics.pool_saturation_rate.saturated],
      [4, 2],
    )
  })

  it('single-read-diet-gate yields main_red_lock from the canonical gate dir', () => {
    const fx = gateEnv()
    const r = spawnSync(process.execPath, [script('single-read-diet-gate.mjs'), '--json'], {
      encoding: 'utf8',
      cwd: fx.state,
      env: fx.env,
    })
    assert.equal(r.status, 0, r.stderr)
    const out = JSON.parse(r.stdout)
    assert.deepEqual(
      [out.action, out.reason, out.redLockReason],
      ['YIELD', 'main_red_lock', 'gate red: tsc'],
    )
    assert.equal(out.redLock, fx.lock)
  })
})

describe('sync-remote-main step bounds', () => {
  // Hang bound: the grandchild sleeps 30 s holding the pipes; waiting on it would still report timedOut.
  it(
    'defaultRun settles at its wall clock even when a grandchild holds the pipes',
    HANG_BOUND,
    async () => {
      const t0 = Date.now()
      const r = await sync.defaultRun('sh', ['-c', 'sleep 30 & sleep 30'], { timeoutMs: 300 })
      assert.equal(r.timedOut, true)
      assert.equal(r.code, null)
      assert.match(r.stderr, /step_timeout after 300ms/)
      checkPerfBudget({
        file: import.meta.filename,
        name: 'default-run-grandchild-pipes',
        ms: Date.now() - t0,
        budgetMs: 5_000,
      })
      assert.ok(sync.SYNC_STEP_TIMEOUT_MS < sync.STALE_LOCK_MS, 'a live holder never looks stale')
    },
  )

  // Hang bound: the ssh shim sleeps 30 s.
  it(
    'a hung ssh step fails the host (lock released) and every step heartbeats the host lock',
    HANG_BOUND,
    async () => {
      const dir = tmp('sync')
      const bin = join(dir, 'bin')
      shim(bin, 'ssh', 'exec sleep 30')
      const local = join(dir, 'local')
      mkdirSync(local)
      const git = (...a: string[]) => spawnSync('git', ['-C', local, ...a], { encoding: 'utf8' })
      git('init', '-q', '-b', 'main')
      git(
        '-c',
        'user.name=t',
        '-c',
        'user.email=t@example.invalid',
        'commit',
        '-q',
        '--allow-empty',
        '-m',
        'c',
      )
      const state = join(dir, 'state')
      const env = {
        ...process.env,
        HOME: dir,
        KOVO_STATE_DIR: state,
        KOVO_SSH_BIN: join(bin, 'ssh'),
      }
      const lockPath = join(state, 'sync-remote-h1.lock')
      const stamps: number[] = []
      const run = (cmd: string, args: string[], o?: Rec) => {
        stamps.push(Number(readFileSync(lockPath, 'utf8').trim().split(/\s+/)[1]))
        return sync.defaultRun(cmd, args, { env, ...o, timeoutMs: 300 })
      }
      const t0 = Date.now()
      const res = await sync.syncRemoteMain(
        { branch: 'main', host: 'h1', remoteRepo: '/srv/kovo', dryRun: false, force: false },
        { env, repoRoot: local, run, tmpRoot: dir, lockDir: state, loadPool: () => [] },
      )
      assert.equal(res.exitCode, 1)
      assert.deepEqual([res.results[0].status, res.results[0].error], ['ERROR', 'ssh_unreachable'])
      checkPerfBudget({
        file: import.meta.filename,
        name: 'hung-ssh-step',
        ms: Date.now() - t0,
        budgetMs: 10_000,
      })
      assert.ok(
        stamps.length >= 2 && stamps.every(s => s >= t0 - 1),
        `heartbeat per step: ${stamps}`,
      )
      assert.equal(existsSync(lockPath), false, 'lock released')
    },
  )
})

/**
 * Host lock busy/steal judged end to end: the real script is spawned against a seeded per-host lock and an ssh PATH
 * shim (records the call, exits 255). A live holder whose boot identity matches is busy (COALESCED + pending, lock
 * untouched, no ssh); a recycled PID (other start time) or another boot is dead and stolen; a legacy 3-field lock is
 * judged by the PID probe alone; a stale heartbeat is stolen even from a matching live holder.
 */
describe('sync-remote-main host lock (real process)', () => {
  const onLinux = existsSync('/proc/self/stat') && existsSync('/proc/sys/kernel/random/boot_id')
  const HOST = 'h1'
  const fixture = () => {
    const dir = tmp('host-lock')
    const bin = join(dir, 'bin')
    const calls = join(dir, 'ssh-calls')
    shim(bin, 'ssh', `echo call >> ${JSON.stringify(calls)}\nexit 255`)
    const repo = join(dir, 'repo')
    mkdirSync(repo)
    const git = (...a: string[]) => spawnSync('git', ['-C', repo, ...a], { encoding: 'utf8' })
    git('init', '-q', '-b', 'main')
    git(
      '-c',
      'user.name=t',
      '-c',
      'user.email=t@example.invalid',
      'commit',
      '-q',
      '--allow-empty',
      '-m',
      'c',
    )
    const sha = git('rev-parse', 'HEAD').stdout.trim()
    const state = join(dir, 'state')
    mkdirSync(state)
    const lockPath = join(state, `sync-remote-${HOST}.lock`)
    const run = () => {
      const argv = [
        script('sync-remote-main.mjs'),
        '--host',
        HOST,
        '--remote-repo',
        '/srv/kovo',
        '--sha',
        sha,
        '--json',
      ]
      const r = spawnSync(process.execPath, argv, {
        encoding: 'utf8',
        env: {
          ...process.env,
          HOME: dir,
          KOVO_STATE_DIR: state,
          KOVO_TMPDIR: dir,
          KOVO_SYNC_REPO: repo,
          KOVO_COMPUTE_POOL: 'local',
          KOVO_SSH_BIN: join(bin, 'ssh'),
          KOVO_SCP_BIN: join(bin, 'ssh'),
        },
      })
      const out = JSON.parse(r.stdout.trim().split('\n').at(-1) || 'null')
      const sshCalls = existsSync(calls) ? readFileSync(calls, 'utf8').trim().split('\n').length : 0
      return { code: r.status, stderr: r.stderr, res: out?.results?.[0], sshCalls }
    }
    return { sha, lockPath, run }
  }
  const liveHolder = (t: Parameters<typeof spawnDisposable>[0]) => {
    const pid = spawnDisposable(t, 'sleep', ['30']).child.pid
    assert.ok(pid, 'holder spawned')
    return pid
  }
  const assertStolen = (fx: ReturnType<typeof fixture>) => {
    const r = fx.run()
    assert.equal(r.code, 1, r.stderr)
    assert.deepEqual([r.res?.status, r.res?.error], ['ERROR', 'ssh_unreachable'])
    assert.ok(r.sshCalls >= 1, 'the stolen lock proceeds to the sync')
    assert.equal(existsSync(fx.lockPath), false, 'the new holder releases the stolen lock')
    assert.equal(existsSync(`${fx.lockPath}.pending`), false, 'no pending request when acquired')
  }
  const assertBusy = (fx: ReturnType<typeof fixture>, text: string) => {
    const r = fx.run()
    assert.equal(r.code, 0, r.stderr)
    assert.equal(r.res?.status, 'COALESCED')
    assert.equal(r.sshCalls, 0, 'a busy host never reaches ssh')
    assert.equal(readFileSync(fx.lockPath, 'utf8'), text, 'holder lock untouched')
    assert.equal(readFileSync(`${fx.lockPath}.pending`, 'utf8'), `${fx.sha}\n`)
  }

  it('a live holder with a matching identity is busy: COALESCED + pending', t => {
    const fx = fixture()
    const pid = liveHolder(t)
    const id = bootIdentity(pid)
    const text = `${pid} ${Date.now()} holdernonce ${id.bootId ?? '-'} ${id.pidStart ?? '-'}\n`
    writeFileSync(fx.lockPath, text)
    assertBusy(fx, text)
  })

  it('a recycled PID (live, other start time) is a dead holder: stolen', { skip: !onLinux }, t => {
    const fx = fixture()
    const pid = liveHolder(t)
    const id = bootIdentity(pid)
    assert.ok(id.pidStart !== null && id.bootId !== null, 'identity readable on Linux')
    writeFileSync(
      fx.lockPath,
      `${pid} ${Date.now()} oldnonce ${id.bootId} ${Number(id.pidStart) + 1}\n`,
    )
    assertStolen(fx)
  })

  it(
    'a holder recorded on another boot is dead even when its PID is live',
    { skip: !onLinux },
    t => {
      const fx = fixture()
      const pid = liveHolder(t)
      const otherBoot = '00000000-0000-0000-0000-000000000000'
      writeFileSync(
        fx.lockPath,
        `${pid} ${Date.now()} oldnonce ${otherBoot} ${bootIdentity(pid).pidStart}\n`,
      )
      assertStolen(fx)
    },
  )

  it('a legacy 3-field lock is judged by the PID probe: live = busy, dead = stolen', t => {
    const fx = fixture()
    const text = `${liveHolder(t)} ${Date.now()} legacynonce\n`
    writeFileSync(fx.lockPath, text)
    assertBusy(fx, text)
    const dead = fixture()
    const deadPid = Number(spawnSync('sh', ['-c', 'echo $$'], { encoding: 'utf8' }).stdout.trim())
    writeFileSync(dead.lockPath, `${deadPid} ${Date.now()} legacynonce\n`)
    assertStolen(dead)
  })

  it('a matching live holder with a stale heartbeat is stolen', t => {
    const fx = fixture()
    const pid = liveHolder(t)
    const id = bootIdentity(pid)
    const staleTs = Date.now() - sync.STALE_LOCK_MS - 60_000
    writeFileSync(
      fx.lockPath,
      `${pid} ${staleTs} holdernonce ${id.bootId ?? '-'} ${id.pidStart ?? '-'}\n`,
    )
    assertStolen(fx)
  })
})
