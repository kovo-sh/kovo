/**
 * Post-job placement on a saturated pool (scripts/lib/post-job-placement.mts): a `pool_saturated` remote-only pick
 * compares the least-loaded remote with the dispatcher host's own headroom (`pool-scheduler.mjs status --json`) and
 * places on the remote through a lease-recording pinned pick when it has at least as much headroom; when that pinned
 * pick declines it waits (re-running the remote-only pick every 20s, up to KOVO_POST_JOB_REMOTE_WAIT_MAX_MS) instead
 * of loading the busier local host (tests/post-job-placement-protect-local.test.ts covers the other capacity reasons).
 * `no_eligible_node` and every pre-pick short-circuit keep the local placement; a heavy gate's pool fault (an
 * unavailable lease ledger, a scheduler fault) re-probes remote, then is unplaced, never local. Scripted scheduler via
 * the injected spawnSync; fake clock (no real sleeping). Plus the REAL
 * pool-scheduler.mjs (pickWithLeases -> selectNode) over an ssh shim reporting a saturated node: the pinned pick must
 * clear the dispatcher-headroom floor (`--min-headroom`), not the job tier floor `bestNode` failed.
 */
import { describe, test } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync as nodeSpawnSync, type SpawnSyncOptions } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { probeFixture, HALF_LOADED_PROBE } from './helpers/pool-probe-fixture.ts'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const SCHEDULER = join(REPO_ROOT, 'scripts/pool-scheduler.mjs')
const pjp = await import(pathToFileURL(join(REPO_ROOT, 'scripts/lib/post-job-placement.mts')).href)
/** post-job-placement's wait probe cadence and default KOVO_POST_JOB_REMOTE_WAIT_MAX_MS. */
const PROBE_MS = 20_000
const REMOTE_WAIT_MAX_MS = 600_000
/** FIX-LOCAL-CPU-SATURATION b: a gate re-probes remotes 6 x 5s before spilling onto an unprotected dispatcher host. */
const SPILL_SLEEPS = [5_000, 5_000, 5_000, 5_000, 5_000, 5_000]
const SPILL_SUBS = ['pick', 'status', ...SPILL_SLEEPS.flatMap(() => ['pick', 'status'])]
const JOB = { stream: 'feat', branch: 'agents/feat', localWorktree: REPO_ROOT }
const KIND = 'pre-enqueue-check'
const NODE = 'kovo-worker-1'
const ENV = { ...process.env, KOVO_POOL_OFF: '', CI: '' }
type Res = { status: number | null; stdout?: string; stderr?: string }

const SATURATED = { action: 'wait', reason: 'pool_saturated', bestNode: NODE, bestHeadroom: 0.2 }
const PINNED_PLACE = { action: 'place', node: NODE, host: NODE, local: false, leaseId: 'lease-9' }
const statusWithLocal = (ratio: number) => ({
  nodes: [
    { name: 'local', local: true, online: true, headroom: { effectiveFreeRatio: ratio } },
    { name: NODE, local: false, online: true, headroom: { effectiveFreeRatio: 0.2 } },
  ],
})

/**
 * Scripted pool-scheduler: `pick` answers by whether it is the remote-only or the pinned pick. `picks` / `statuses`
 * script successive remote-only picks / status reads (the last entry repeats).
 */
function scripted(script: {
  pick?: object
  status?: object
  pinned?: object
  picks?: object[]
  statuses?: object[]
}) {
  const calls: string[][] = []
  const picks = script.picks ?? [script.pick!]
  const statuses = script.statuses ?? [script.status ?? {}]
  let pickN = 0
  let statusN = 0
  const nth = (xs: object[], n: number) => xs[Math.min(n, xs.length - 1)]
  const spawn = (_cmd: string, args: string[], _opts: SpawnSyncOptions): Res => {
    const sub = args[0]?.endsWith('pool-scheduler.mjs') ? args[1] : null
    calls.push(args.slice(1))
    const json = (d: object | undefined, ok: boolean): Res => ({
      status: ok ? 0 : 3,
      stdout: d ? `${JSON.stringify(d)}\n` : '',
    })
    if (sub === 'status') return json(nth(statuses, statusN++), true)
    if (sub === 'pick') {
      const d = args.includes('--node-name') ? script.pinned : nth(picks, pickN++)
      return json(d, (d as { action?: string } | undefined)?.action === 'place')
    }
    return { status: 0, stdout: '', stderr: '' }
  }
  return { calls, spawn, subs: () => calls.map(c => c[0]) }
}

/** Fake clock: `sleep` advances `now` (never blocks); `sleeps` records each requested interval. */
function fakeClock() {
  let t = 1_000
  const sleeps: number[] = []
  return { now: () => t, sleep: (ms: number) => void (sleeps.push(ms), (t += ms)), sleeps }
}

function place(spawnSync: unknown, env: object = ENV, clock = fakeClock()) {
  const lines: string[] = []
  const p = pjp.withPostJobPlacement(
    JOB,
    KIND,
    { repoRoot: REPO_ROOT, env, say: (l: string) => lines.push(l), spawnSync, clock },
    (placed: unknown) => placed,
  )
  return { p, lines, sleeps: clock.sleeps }
}
const logLine = (at: string) => `[kovo-dispatch] POST_JOB_PLACEMENT job=feat kind=${KIND} ${at}`

describe('post-job placement on a saturated pool', () => {
  test('remote headroom >= local: a lease-recording pinned pick places on the best remote', () => {
    const s = scripted({ pick: SATURATED, status: statusWithLocal(0.1), pinned: PINNED_PLACE })
    const { p, lines } = place(s.spawn)
    assert.deepEqual(p, { where: 'remote', node: NODE, host: NODE, leaseId: 'lease-9' })
    assert.deepEqual(s.subs(), ['pick', 'status', 'pick', 'release'])
    const pinned = s.calls[2]!
    assert.equal(pinned[pinned.indexOf('--node-name') + 1], NODE)
    assert.equal(pinned[pinned.indexOf('--job') + 1], KIND)
    assert.equal(pinned[pinned.indexOf('--lease-pid') + 1], String(process.pid))
    assert.equal(pinned[pinned.indexOf('--min-headroom') + 1], '0.1', 'floor = local headroom')
    assert.ok(!pinned.includes('--dry-run') && !pinned.includes('--no-lease'))
    assert.deepEqual(s.calls[3], ['release', '--lease-id', 'lease-9', '--json'])
    assert.deepEqual(lines, [
      logLine(`host=${NODE} reason=saturated_least_loaded (local=0.10 best=0.20)`),
    ])
  })

  test('equal headroom still prefers the remote (the dispatcher host runs the merge train)', () => {
    const s = scripted({ pick: SATURATED, status: statusWithLocal(0.2), pinned: PINNED_PLACE })
    assert.equal(place(s.spawn).p.where, 'remote')
  })

  test('(d) local has more headroom: no pinned pick, 30s remote re-probe, then placed local', () => {
    const s = scripted({ pick: SATURATED, status: statusWithLocal(0.35), pinned: PINNED_PLACE })
    const { p, lines, sleeps } = place(s.spawn)
    const why = 'pick: pool_saturated; local=0.35 best=0.20'
    assert.deepEqual(p, { where: 'local', why })
    assert.deepEqual(s.subs(), SPILL_SUBS)
    assert.deepEqual(sleeps, SPILL_SLEEPS, '(d) local better: spill grace only')
    assert.equal(lines.filter(l => l.includes(`reason=remote_headroom_wait (${why})`)).length, 6)
    assert.equal(
      lines.at(-1),
      logLine(`host=local reason=no_remote_eligible (${why}) waited_ms=30000`),
    )
  })

  test('(a) local worse, pinned declines: waits one probe, the second remote-only pick places', () => {
    const picks = [SATURATED, PINNED_PLACE]
    const s = scripted({ picks, status: statusWithLocal(0.1), pinned: SATURATED })
    const { p, lines, sleeps } = place(s.spawn)
    assert.deepEqual(p, { where: 'remote', node: NODE, host: NODE, leaseId: 'lease-9' })
    assert.deepEqual(s.subs(), ['pick', 'status', 'pick', 'pick', 'release'])
    assert.ok(s.calls[3]!.includes('--exclude-node') && !s.calls[3]!.includes('--node-name'))
    assert.deepEqual(sleeps, [PROBE_MS])
    const why = 'pick: pool_saturated; local=0.10 best=0.20'
    assert.deepEqual(lines, [
      `[kovo-dispatch] POST_JOB_PLACEMENT_WAIT job=feat kind=${KIND} waited_ms=0 reason=local_protected_wait (${why})`,
      logLine(`host=${NODE} reason=local_protected_wait (${why}) waited_ms=${PROBE_MS}`),
    ])
  })

  test('(b) local headroom recovers above the best remote during the wait: placed local', () => {
    const statuses = [statusWithLocal(0.1), statusWithLocal(0.1), statusWithLocal(0.4)]
    const s = scripted({ picks: [SATURATED], statuses, pinned: SATURATED })
    const { p, lines, sleeps } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: pool_saturated; local=0.40 best=0.20' })
    assert.deepEqual(s.subs(), ['pick', 'status', 'pick', 'pick', 'status', 'pick', 'status'])
    assert.deepEqual(sleeps, [PROBE_MS, PROBE_MS])
    assert.equal(lines.filter(l => l.includes('POST_JOB_PLACEMENT_WAIT')).length, 2)
    assert.match(
      lines.at(-1)!,
      /host=local reason=no_remote_eligible \(pick: pool_saturated; local=0\.40 best=0\.20\) waited_ms=40000$/,
    )
  })

  test('(c) the remote-wait budget runs out: placed local with local_protected_wait_deadline', () => {
    const s = scripted({ picks: [SATURATED], status: statusWithLocal(0.1), pinned: SATURATED })
    const { p, lines, sleeps } = place(s.spawn)
    const why = 'pick: pool_saturated; local=0.10 best=0.20'
    assert.deepEqual(p, { where: 'local', why: `local_protected_wait_deadline; ${why}` })
    assert.equal(
      sleeps.reduce((a, b) => a + b, 0),
      REMOTE_WAIT_MAX_MS,
    )
    assert.ok(sleeps.every(ms => ms > 0 && ms <= PROBE_MS))
    assert.equal(lines.filter(l => l.includes('POST_JOB_PLACEMENT_WAIT')).length, sleeps.length)
    assert.equal(
      lines.at(-1),
      logLine(
        `host=local reason=local_protected_wait_deadline (${why}) waited_ms=${REMOTE_WAIT_MAX_MS}`,
      ),
    )
  })

  test('the pool stops reporting saturation mid-wait: the pre-wait local rule applies', () => {
    const picks = [SATURATED, { action: 'wait', reason: 'no_eligible_node', bestNode: null }]
    const s = scripted({ picks, status: statusWithLocal(0.1), pinned: SATURATED })
    const { p } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: no_eligible_node' })
  })

  test('unreadable local headroom fails closed to the local placement (no pinned pick)', () => {
    const s = scripted({ pick: SATURATED, status: { nodes: [] }, pinned: PINNED_PLACE })
    const { p } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: pool_saturated; local=unknown best=0.20' })
    assert.deepEqual(s.subs(), SPILL_SUBS)
  })

  test('(e) no_eligible_node keeps the local placement without reading headroom or pinning', () => {
    const s = scripted({ pick: { action: 'wait', reason: 'no_eligible_node', bestNode: null } })
    const { p, lines } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: no_eligible_node' })
    assert.deepEqual(s.subs(), ['pick'])
    assert.deepEqual(lines, [
      logLine('host=local reason=no_remote_eligible (pick: no_eligible_node)'),
    ])
  })

  test('insufficient_cores on a healthy local host keeps the local placement without pinning', () => {
    const pick = { action: 'wait', reason: 'insufficient_cores', bestNode: NODE, bestHeadroom: 0.4 }
    const s = scripted({ pick, status: statusWithLocal(0.5), pinned: PINNED_PLACE })
    const why = 'pick: insufficient_cores; local=0.50 best=unknown'
    assert.deepEqual(place(s.spawn).p, { where: 'local', why })
    assert.deepEqual(s.subs(), SPILL_SUBS)
  })

  test('(e) KOVO_POOL_OFF and the test context short-circuit before any scheduler call', () => {
    const s = scripted({ pick: SATURATED, status: statusWithLocal(0.1), pinned: PINNED_PLACE })
    const off = place(s.spawn, { ...ENV, KOVO_POOL_OFF: '1' })
    assert.deepEqual(off.p, { where: 'local', why: 'KOVO_POOL_OFF=1 / CI' })
    const testEnv = { ...ENV, NODE_TEST_CONTEXT: 'child', KOVO_SSH_BIN: '', KOVO_COMPUTE_POOL: '' }
    const inTest = place(undefined, testEnv)
    assert.deepEqual(inTest.p, { where: 'local', why: 'test-context' })
    assert.deepEqual(s.calls, [])
  })
})

/**
 * 128 cores, load 100.6: effectiveFreeRatio 0.075 (below the 0.08 gate tier) with 8.2 free cores, so the
 * pre-enqueue-check's gate-shard bill (8 cores) and RAM still fit -> pool_saturated, never insufficient cores.
 */
const SATURATED_PROBE = '100.60 100.60 128 268435456 268435456 1 1 1 0'
const SATURATED_RATIO = 0.075

/** A pool of `local` + NODE whose fixed probes report SATURATED_PROBE (local: half loaded); ssh is never used. */
function saturatedPool(): { env: NodeJS.ProcessEnv; leases: string; dispose: () => void } {
  const dir = mkdtempSync(join(tmpdir(), 'pjp-saturated-'))
  mkdirSync(join(dir, 'bin'))
  const ssh = join(dir, 'bin', 'ssh')
  writeFileSync(ssh, '#!/bin/sh\nexit 255\n') // a stray ssh call fails, never reaches a real host
  chmodSync(ssh, 0o755)
  const leases = join(dir, 'pool-leases.json')
  const env: NodeJS.ProcessEnv = {
    ...ENV,
    KOVO_SSH_BIN: ssh,
    KOVO_COMPUTE_POOL: `local,${NODE}`,
    KOVO_POOL_PROBE_FIXTURE: probeFixture({ local: HALF_LOADED_PROBE, [NODE]: SATURATED_PROBE }),
    KOVO_POOL_LEASES_PATH: leases,
    KOVO_POOL_LEASES_OFF: '',
  }
  return { env, leases, dispose: () => rmSync(dir, { recursive: true, force: true }) }
}
const activeLeases = (path: string): unknown[] =>
  existsSync(path) ? JSON.parse(readFileSync(path, 'utf8')).leases : []

describe('saturated fallback against the real pool-scheduler', () => {
  const pick = (env: NodeJS.ProcessEnv, extra: string[]) => {
    const args = [SCHEDULER, 'pick', '--job', KIND, '--lease-pid', String(process.pid), ...extra]
    const r = nodeSpawnSync(process.execPath, [...args, '--json'], {
      cwd: REPO_ROOT,
      env,
      encoding: 'utf8',
      timeout: 20_000,
    })
    return { status: r.status, d: JSON.parse(r.stdout.trim().split('\n').pop() ?? 'null') }
  }

  test('pick --node-name keeps the tier floor; --min-headroom replaces it inside the lease transaction', t => {
    const pool = saturatedPool()
    t.after(pool.dispose)
    const remoteOnly = pick(pool.env, ['--exclude-node', 'local'])
    assert.equal(remoteOnly.status, 3)
    assert.deepEqual(
      [remoteOnly.d.reason, remoteOnly.d.bestNode, remoteOnly.d.bestHeadroom],
      ['pool_saturated', NODE, SATURATED_RATIO],
    )
    const tierFloor = pick(pool.env, ['--node-name', NODE])
    assert.equal(
      tierFloor.d.reason,
      'pool_saturated',
      'the same node against the same floor waits again',
    )
    const aboveNode = pick(pool.env, ['--node-name', NODE, '--min-headroom', '0.1'])
    assert.equal(aboveNode.d.action, 'wait', 'a floor above the node headroom is still enforced')
    assert.equal(activeLeases(pool.leases).length, 0)
    const belowNode = pick(pool.env, ['--node-name', NODE, '--min-headroom', '0.05'])
    assert.equal(belowNode.status, 0)
    assert.deepEqual([belowNode.d.action, belowNode.d.node], ['place', NODE])
    assert.equal(typeof belowNode.d.leaseId, 'string')
    assert.equal(activeLeases(pool.leases).length, 1, 'the pinned placement records its lease')
  })

  test('--min-headroom is validated and pick-only', () => {
    for (const bad of [
      ['pick', '--job', KIND, '--min-headroom', '1.5'],
      ['pick', '--job', KIND, '--min-headroom', '-0.1'],
      ['pick', '--job', KIND, '--min-headroom', '1e-3'],
      ['status', '--min-headroom', '0.1'],
    ]) {
      const r = nodeSpawnSync(process.execPath, [SCHEDULER, ...bad], { encoding: 'utf8', env: ENV })
      assert.equal(r.status, 2, bad.join(' '))
      assert.match(r.stderr, /--min-headroom/)
    }
  })

  /** Real scheduler for pick/release; `status --json` scripted to pin the dispatcher host's headroom. */
  const realSchedulerWithLocal = (localRatio: number) => {
    const subs: string[] = []
    const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions): Res => {
      subs.push(String(args[1]))
      if (args[1] === 'status') {
        return { status: 0, stdout: `${JSON.stringify(statusWithLocal(localRatio))}\n` }
      }
      const r = nodeSpawnSync(cmd, args, { ...opts, encoding: 'utf8', timeout: 20_000 })
      return { status: r.status, stdout: r.stdout, stderr: r.stderr }
    }
    return { spawn, subs }
  }

  test('local headroom below the saturated remote: placed remote via the pinned pick, lease released', t => {
    const pool = saturatedPool()
    t.after(pool.dispose)
    const s = realSchedulerWithLocal(0.05)
    let leasesWhileRunning: unknown[] = []
    const lines: string[] = []
    const p = pjp.withPostJobPlacement(
      JOB,
      KIND,
      { repoRoot: REPO_ROOT, env: pool.env, say: (l: string) => lines.push(l), spawnSync: s.spawn },
      (placed: unknown) => {
        leasesWhileRunning = activeLeases(pool.leases)
        return placed
      },
    )
    assert.deepEqual([p.where, p.node, p.host], ['remote', NODE, NODE], JSON.stringify(p))
    assert.equal(typeof p.leaseId, 'string')
    assert.deepEqual(s.subs, ['pick', 'status', 'pick', 'release'])
    assert.equal(leasesWhileRunning.length, 1)
    assert.equal(activeLeases(pool.leases).length, 0, 'lease released after the run')
    assert.deepEqual(lines, [
      logLine(`host=${NODE} reason=saturated_least_loaded (local=0.05 best=0.07)`),
    ])
  })

  test('local headroom above the saturated remote: stays local, no pinned pick', t => {
    const pool = saturatedPool()
    t.after(pool.dispose)
    const s = realSchedulerWithLocal(0.3)
    const { p } = place(s.spawn, pool.env)
    assert.deepEqual(p, { where: 'local', why: 'pick: pool_saturated; local=0.30 best=0.07' })
    assert.deepEqual(s.subs, SPILL_SUBS)
  })
})

describe('a heavy gate never spills local on a pool fault', () => {
  const LEDGER_DOWN = { action: 'wait', reason: 'lease_ledger_unavailable', bestNode: null }
  const WAIT_40S = { ...ENV, KOVO_POST_JOB_REMOTE_WAIT_MAX_MS: String(2 * PROBE_MS) }
  const faultWait = (pick: string) => `remote_fault_wait (pick: ${pick})`

  test('an unavailable lease ledger re-probes remote; the next remote-only pick places', () => {
    const s = scripted({ picks: [LEDGER_DOWN, PINNED_PLACE] })
    const { p, lines, sleeps } = place(s.spawn)
    assert.deepEqual(p, { where: 'remote', node: NODE, host: NODE, leaseId: 'lease-9' })
    assert.deepEqual(s.subs(), ['pick', 'pick', 'release'], 'no headroom read, no local slot')
    assert.deepEqual(sleeps, [PROBE_MS])
    const why = faultWait('lease_ledger_unavailable')
    assert.deepEqual(lines, [
      `[kovo-dispatch] POST_JOB_PLACEMENT_WAIT job=feat kind=${KIND} waited_ms=0 reason=${why}`,
      logLine(`host=${NODE} reason=${why} waited_ms=${PROBE_MS}`),
    ])
  })

  test('a fault that outlasts KOVO_POST_JOB_REMOTE_WAIT_MAX_MS is unplaced (fail closed), never local', () => {
    const s = scripted({ picks: [LEDGER_DOWN] })
    const { p, lines, sleeps } = place(s.spawn, WAIT_40S)
    const reason = `${faultWait('lease_ledger_unavailable')}; remote wait deadline`
    assert.deepEqual(p, { where: 'unplaced', reason })
    assert.deepEqual(s.subs(), ['pick', 'pick', 'pick'])
    assert.deepEqual(sleeps, [PROBE_MS, PROBE_MS])
    assert.equal(
      lines.at(-1),
      logLine(`host=none reason=unplaced (${reason}) waited_ms=${2 * PROBE_MS}`),
    )
  })

  test('a scheduler fault (no decision) that clears to no_eligible_node keeps the local rule', () => {
    const s = scripted({
      picks: [{}, { action: 'wait', reason: 'no_eligible_node', bestNode: null }],
    })
    const { p, lines } = place(s.spawn)
    assert.deepEqual(p, { where: 'local', why: 'pick: no_eligible_node' })
    assert.match(lines[0]!, /reason=remote_fault_wait \(pick: no decision exit=3\)$/)
  })

  test('a non-gate post-job (kernel-review session) still places local on a pool fault', () => {
    const s = scripted({ picks: [LEDGER_DOWN] })
    const deps = { repoRoot: REPO_ROOT, env: ENV, spawnSync: s.spawn, clock: fakeClock() }
    const p = pjp.withPostJobPlacement(JOB, 'kernel-review', deps, (placed: unknown) => placed)
    assert.deepEqual(p, { where: 'local', why: 'pick: lease_ledger_unavailable' })
    assert.deepEqual(s.subs(), ['pick'])
  })

  test('real pool-scheduler with an unreadable lease ledger: the gate is unplaced, no lease file', t => {
    const pool = saturatedPool()
    t.after(pool.dispose)
    const blocker = join(dirname(pool.leases), 'not-a-dir')
    writeFileSync(blocker, '')
    const env = {
      ...pool.env,
      ...WAIT_40S,
      KOVO_POOL_LEASES_PATH: join(blocker, 'pool-leases.json'),
    }
    const subs: string[] = []
    const spawn = (cmd: string, args: string[], opts: SpawnSyncOptions): Res => {
      subs.push(String(args[1]))
      const r = nodeSpawnSync(cmd, args, { ...opts, encoding: 'utf8', timeout: 20_000 })
      return { status: r.status, stdout: r.stdout, stderr: r.stderr }
    }
    const { p } = place(spawn, env)
    const reason = `${faultWait('lease_ledger_unavailable')}; remote wait deadline`
    assert.deepEqual(p, { where: 'unplaced', reason })
    assert.deepEqual(subs, ['pick', 'pick', 'pick'])
  })
})
