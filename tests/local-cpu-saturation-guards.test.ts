/**
 * FIX-LOCAL-CPU-SATURATION a + b + d + e guards:
 *   (a) `--pool local` (the Codex / local-only CLI default) never pins post-job placement: only an explicit
 *       `--post-job-pool local` does, so a Codex job's pre-enqueue-check is placed on a headless worker;
 *   (b) worker-gate.sh caps the interactive workstation's fast suites at <= 6 jobs (headless nodes unchanged), and a
 *       heavy post-job gate re-probes remotes 6 x 5s before spilling onto an unprotected dispatcher host;
 *   (d) AgY research / review jobs stay eligible for remote AgY nodes under the default `--pool auto`;
 *   (e) the fleet-wide >30m `kf-*` orphan reaper signals only matching orphans (real processes, fake `ps` snapshot),
 *       is rate-limited per node, and rides the real pool-scheduler CLI's probe ssh call (an executing ssh shim).
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync, type ChildProcess, type SpawnSyncOptions } from 'node:child_process'
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { spawnDisposable } from './helpers/disposable.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const lib = (rel: string) => pathToFileURL(join(REPO_ROOT, rel)).href
const pjp = await import(lib('scripts/lib/post-job-placement.mts'))
const kd = await import(lib('scripts/kovo-dispatch.mjs'))
const reg = await import(lib('scripts/lib/agy-node-registry.mts'))
const reaper = await import(lib('scripts/lib/pool-orphan-reaper.mts'))
const sched = await import(lib('scripts/pool-scheduler.mjs'))

const NODE = 'kovo-worker-1'
const JOB = { stream: 'feat', branch: 'agents/feat', localWorktree: REPO_ROOT }
const PLACE = { action: 'place', node: NODE, host: NODE, local: false, leaseId: 'lease-1' }
const SATURATED = { action: 'wait', reason: 'pool_saturated', bestNode: NODE, bestHeadroom: 0.2 }
const healthyLocal = {
  nodes: [{ name: 'local', local: true, headroom: { effectiveFreeRatio: 0.8 } }],
}
type Res = { status: number | null; stdout?: string; stderr?: string }

function scratch(t: { after: (fn: () => void) => void }, prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  return dir
}

/** Scripted pool-scheduler (successive remote-only picks, the last repeats) + a fake clock. */
function placeScripted(dir: string, kind: string, picks: object[], job: object = JOB, extra = {}) {
  const subs: string[] = []
  let n = 0
  const spawnSync = (_c: string, args: string[], _o: SpawnSyncOptions): Res => {
    subs.push(String(args[1]))
    const d = args[1] === 'pick' ? picks[Math.min(n++, picks.length - 1)] : healthyLocal
    if (args[1] === 'release') return { status: 0, stdout: '' }
    return { status: 0, stdout: `${JSON.stringify(d)}\n` }
  }
  let t = 0
  const sleeps: number[] = []
  const clock = { now: () => t, sleep: (ms: number) => void (sleeps.push(ms), (t += ms)) }
  const env = {
    ...process.env,
    KOVO_POOL_OFF: '',
    CI: '',
    KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
    KOVO_POOL_EVENTS_OFF: '1',
    ...extra,
  }
  const lines: string[] = []
  const deps = { repoRoot: REPO_ROOT, env, say: (l: string) => lines.push(l), spawnSync, clock }
  const p = pjp.withPostJobPlacement(job, kind, deps, (x: unknown) => x)
  return { p, subs, sleeps, lines }
}

describe('(a) post-job placement is decoupled from --pool local', () => {
  const brief = () => {
    const dir = mkdtempSync(join(tmpdir(), 'lcs-brief-'))
    writeFileSync(join(dir, 'b.md'), 'brief\n')
    return { dir, file: join(dir, 'b.md') }
  }
  test('a Codex --pool local dispatch leaves postJobPool unset; only --post-job-pool local pins it', t => {
    const b = brief()
    t.after(() => rmSync(b.dir, { recursive: true, force: true }))
    const argv = ['--stream', 'cx', '--prompt-file', b.file, '--model', 'sol', '--pool', 'local']
    const codex = kd.parseDispatchArgs(argv, { cwd: b.dir })
    assert.deepEqual([codex.pool, codex.postJobPool], ['local', undefined])
    const pinned = kd.parseDispatchArgs([...argv, '--post-job-pool', 'local'], { cwd: b.dir })
    assert.equal(pinned.postJobPool, 'local')
  })

  test('the Codex job pre-enqueue-check (postJobPool auto) is placed on a headless worker', t => {
    const dir = scratch(t, 'lcs-a-')
    const auto = placeScripted(dir, 'pre-enqueue-check', [PLACE], { ...JOB, postJobPool: 'auto' })
    assert.deepEqual(auto.p, { where: 'remote', node: NODE, host: NODE, leaseId: 'lease-1' })
    assert.deepEqual(auto.subs, ['pick', 'release'])
    const local = placeScripted(dir, 'pre-enqueue-check', [PLACE], { ...JOB, postJobPool: 'local' })
    assert.deepEqual(local.p, { where: 'local', why: 'dispatch --post-job-pool local' })
    assert.deepEqual(local.subs, [], 'the explicit pin never asks the pool')
  })

  test('real kovo-dispatch: --post-job-pool is documented and validated', () => {
    const run = (args: string[]) =>
      spawnSync(process.execPath, [join(REPO_ROOT, 'scripts/kovo-dispatch.mjs'), ...args], {
        cwd: REPO_ROOT,
        encoding: 'utf8',
        timeout: 20_000,
      })
    assert.ok(run(['--help']).stdout.includes('--post-job-pool <mode>'))
    const bad = run(['--post-job-pool', 'bogus'])
    assert.equal(bad.status, 2, bad.stderr)
    assert.ok(bad.stderr.includes('--post-job-pool must be one of auto|local|remote'))
  })
})

describe('(b) local CPU headroom', () => {
  const plan = (env: Record<string, string>) => {
    const base: NodeJS.ProcessEnv = { ...process.env, KOVO_GATE_MEM_MB: '131072', ...env }
    for (const k of ['KOVO_FAST_TEST_JOBS', 'CI', 'KOVO_POOL_REMOTE', 'KOVO_POOL_JOB_KIND'])
      if (!(k in env)) delete base[k]
    const r = spawnSync(
      'bash',
      [join(REPO_ROOT, 'scripts/worker-gate.sh'), '--print-parallelism'],
      {
        cwd: REPO_ROOT,
        env: base,
        encoding: 'utf8',
        timeout: 20_000,
      },
    )
    assert.equal(r.status, 0, r.stderr)
    return JSON.parse(r.stdout) as { fastTestJobs: number | null; fastTestJobsSource: string }
  }

  test('worker-gate caps the interactive workstation at <= 6 fast jobs; headless nodes keep their scale', () => {
    const local = plan({ KOVO_GATE_CPUS: '32' })
    assert.deepEqual([local.fastTestJobs, local.fastTestJobsSource], [6, 'interactive-local-cap'])
    assert.equal(plan({ KOVO_GATE_CPUS: '6' }).fastTestJobs, 5, 'cpus - 1 below the cap')
    const headless = plan({
      KOVO_GATE_CPUS: '32',
      KOVO_POOL_REMOTE: '1',
      KOVO_POOL_JOB_KIND: 'merge-gate',
    })
    assert.deepEqual(
      [headless.fastTestJobs, headless.fastTestJobsSource],
      [22, 'headless-pool-node'],
    )
    const explicit = plan({ KOVO_GATE_CPUS: '32', KOVO_FAST_TEST_JOBS: '12' })
    assert.equal(explicit.fastTestJobs, 12, 'an explicit KOVO_FAST_TEST_JOBS still wins')
  })

  test('a gate re-probes remotes every 5s before spilling local; a freed worker takes it', t => {
    const dir = scratch(t, 'lcs-b-')
    const freed = placeScripted(dir, 'pre-enqueue-check', [SATURATED, SATURATED, PLACE])
    assert.equal(freed.p.where, 'remote')
    assert.deepEqual(freed.sleeps, [5_000, 5_000])
    assert.match(
      freed.lines.at(-1)!,
      /host=kovo-worker-1 reason=remote_headroom_wait .* waited_ms=10000$/,
    )

    const spill = placeScripted(dir, 'preflight-review', [SATURATED])
    assert.equal(spill.p.where, 'local')
    assert.deepEqual(
      spill.sleeps,
      [5_000, 5_000, 5_000, 5_000, 5_000, 5_000],
      '30s grace, then local',
    )

    const session = placeScripted(dir, 'kernel-review', [SATURATED])
    assert.deepEqual(
      [session.p.where, session.sleeps],
      ['local', []],
      'sessions are not heavy gates',
    )
    const env = { KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: '0' }
    const bounded = placeScripted(dir, 'pre-enqueue-check', [SATURATED], JOB, env)
    assert.deepEqual(
      [bounded.p.where, bounded.sleeps],
      ['local', []],
      'the operator wait bound caps it',
    )
  })
})

describe('(d) AgY research / review are remote-eligible under the default --pool auto', () => {
  const store = {
    pin: () => null,
    nodes: () => [
      {
        node: 'kw-1',
        account: 'acct-1',
        online: true,
        agyVersion: '1.0.0',
        signedIn: true,
        geminiRemainingPct: 50,
        updatedAt: '2026-12-12T00:00:00Z',
      },
    ],
    remotePoolNodes: () => ['kw-1'],
    localDisabled: () => false,
  }
  const place = (pool: string) =>
    reg.placeAgyJob({
      key: 'r',
      pool,
      localPin: null,
      store,
      moveSession: false,
      ErrorClass: Error,
    })

  test('research and review carry no local state pin; auto places remote, --pool local stays local', () => {
    for (const mode of ['research', 'review']) {
      const ctx = { external: false, selfInHead: true, worktreeByBranch: new Map() }
      assert.equal(kd.localPinReason({ stream: 'r', mode }, ctx, { pool: 'auto' }), null, mode)
    }
    assert.equal(place('auto').kind, 'remote')
    assert.equal(place('local').kind, 'local')
  })
})

describe('(e) fleet-wide >30m kf-* orphan reaper', () => {
  type Ctx = { after: (fn: () => void | Promise<void>) => void }
  /** A real child process (own process group, torn down after the test); `trapTerm` ignores SIGTERM. */
  const child = (t: Ctx, trapTerm = false): ChildProcess =>
    spawnDisposable(
      t,
      'sh',
      ['-c', trapTerm ? "trap '' TERM; while :; do sleep 0.2; done" : 'sleep 30'],
      {
        stdio: 'ignore',
      },
    ).child
  const exited = (c: ChildProcess, ms: number) =>
    new Promise<NodeJS.Signals | 'alive'>(res => {
      if (c.signalCode) return res(c.signalCode)
      const timer = setTimeout(() => res('alive'), ms)
      c.once('exit', (_code, sig) => (clearTimeout(timer), res(sig ?? 'alive')))
    })
  const alive = (c: ChildProcess) => c.exitCode === null && c.signalCode === null
  const KF = '/home/u/.cache/kovo/tmp/kf-Ab12/t'
  /** A fake `ps` printing `rows` (real pids, scripted etimes/args) first on PATH. */
  function fakePs(dir: string, rows: string[]): string {
    const bin = join(dir, 'bin')
    mkdirSync(bin, { recursive: true })
    writeFileSync(join(dir, 'ps.out'), `${rows.join('\n')}\n`)
    writeFileSync(join(bin, 'ps'), `#!/bin/sh\ncat '${join(dir, 'ps.out')}'\n`)
    chmodSync(join(bin, 'ps'), 0o755)
    return bin
  }

  test('signals only >1800s kf-*/kovo-dispatch-test-* orphans; never young, foreign, CLI-room or dispatcher ones', async t => {
    const dir = scratch(t, 'lcs-e-')
    const kids = {
      term: child(t),
      kill: child(t, true),
      young: child(t),
      edge: child(t),
      foreign: child(t),
      room: child(t),
      dispatcher: child(t),
    }
    const bin = fakePs(dir, [
      `${kids.term.pid} 2000 node ${KF}/stub-server.mjs`,
      `${kids.kill.pid} 4000 bash /home/u/t/kovo-dispatch-test-x1/bin/fake-claude`,
      `${kids.young.pid} 100 node ${KF}/stub-server.mjs`,
      `${kids.edge.pid} 1800 node ${KF}/stub-server.mjs`,
      `${kids.foreign.pid} 9000 node /home/u/projects/app/server.mjs`,
      `${kids.room.pid} 9000 claude --add-dir ${KF}`,
      `${kids.dispatcher.pid} 9000 node scripts/kovo-dispatch.mjs --prompt-file ${KF}/b.md`,
    ])
    const runLocal = (script: string) => {
      const r = spawnSync('/bin/sh', ['-c', script], {
        env: { PATH: `${bin}:/usr/bin:/bin` },
        encoding: 'utf8',
      })
      return Promise.resolve({ stdout: r.stdout })
    }
    const lines: string[] = []
    const say = (l: string) => lines.push(l)
    await reaper.reapLocalOrphans('local', runLocal, say)
    assert.deepEqual(lines, ['[pool-scheduler] ORPHAN_KF_REAPED node=local count=2'])
    assert.equal(await exited(kids.term, 3_000), 'SIGTERM')
    assert.equal(await exited(kids.kill, 3_000), 'SIGKILL')
    for (const k of ['young', 'edge', 'foreign', 'room', 'dispatcher'] as const)
      assert.ok(alive(kids[k]), `${k} untouched`)
  })

  test('claims are rate-limited per node; probePool runs the claimed reaps (local beside, remote inside the probe)', async t => {
    const dir = scratch(t, 'lcs-e-claim-')
    const stampFile = join(dir, 'state', 'reap.json')
    const say = () => undefined
    const nodes = [{ name: 'local' }, { name: 'kw-9' }]
    const first = reaper.claimOrphanReaps(nodes, { stampFile, now: 1e12, say })
    assert.deepEqual([...first], ['local', 'kw-9'])
    assert.deepEqual(
      [...reaper.claimOrphanReaps(nodes, { stampFile, now: 1e12 + 60_000, say })],
      [],
    )
    const later = reaper.claimOrphanReaps(nodes, { stampFile, now: 1e12 + 601_000, say })
    assert.deepEqual([...later], ['local', 'kw-9'], 'due again after the interval')

    const scripts: string[] = []
    const lines: string[] = []
    const exec = async (_h: string, script: string) => {
      scripts.push(script)
      return { code: 0, stdout: 'ORPHAN_KF_REAPED 4\n1.0 1.0 8 16000000 12000000 1 1 0 0\n' }
    }
    const reap = {
      claim: () => new Set(['kw-9']),
      runLocal: async () => ({ stdout: '' }),
      say: (l: string) => lines.push(l),
    }
    const state = await sched.probePool({ nodes: [{ name: 'kw-9' }], deps: { exec, reap } })
    assert.equal(state.nodes[0].online, true, 'the reap line never breaks the probe parse')
    assert.equal(scripts.length, 1, 'no extra ssh round trip')
    assert.ok(
      scripts[0]!.includes('KOVO_ORPHAN_KF_REAPER') &&
        scripts[0]!.includes(sched.REMOTE_PROBE_SCRIPT),
    )
    assert.deepEqual(lines, ['[pool-scheduler] ORPHAN_KF_REAPED node=kw-9 count=4'])
  })

  test('real pool-scheduler status reaps a remote node through its probe ssh call, then rate-limits', async t => {
    const dir = scratch(t, 'lcs-e-cli-')
    const orphan = child(t)
    const bystander = child(t)
    const bin = fakePs(dir, [
      `${orphan.pid} 2500 node ${KF}/stub-server.mjs`,
      `${bystander.pid} 2500 node /home/u/projects/app/server.mjs`,
    ])
    const ssh = join(dir, 'ssh')
    const log = join(dir, 'ssh.log')
    writeFileSync(
      ssh,
      [
        '#!/usr/bin/env bash',
        'for a; do s="$a"; done',
        `case "$s" in *KOVO_ORPHAN_KF_REAPER*) echo reap >> '${log}';; *) echo probe >> '${log}';; esac`,
        `HOME='${dir}' PATH='${bin}:/usr/bin:/bin' exec sh -c "$s"`,
      ].join('\n'),
    )
    chmodSync(ssh, 0o755)
    const env: NodeJS.ProcessEnv = {
      ...process.env,
      KOVO_SSH_BIN: ssh,
      KOVO_COMPUTE_POOL: NODE,
      KOVO_STATE_DIR: join(dir, 'state'),
      KOVO_POOL_LEASES_OFF: '1',
      KOVO_POOL_EVENTS_OFF: '1',
    }
    delete env.NODE_TEST_CONTEXT // in-process probes skip the reaper under the test runner; the CLI here must not
    const status = () =>
      spawnSync(
        process.execPath,
        [join(REPO_ROOT, 'scripts/pool-scheduler.mjs'), 'status', '--json'],
        {
          cwd: REPO_ROOT,
          env,
          encoding: 'utf8',
          timeout: 20_000,
        },
      )
    const first = status()
    assert.equal(first.status, 0, first.stderr)
    assert.ok(first.stderr.includes(`ORPHAN_KF_REAPED node=${NODE} count=1`), first.stderr)
    assert.equal(JSON.parse(first.stdout).nodes[0].online, true, first.stdout)
    assert.equal(await exited(orphan, 3_000), 'SIGTERM')
    assert.ok(alive(bystander), 'a non-kf process is never signalled')
    assert.equal(status().status, 0)
    assert.equal(
      readFileSync(log, 'utf8'),
      'reap\nprobe\n',
      'one ssh call each; the second is rate-limited',
    )
  })
})
