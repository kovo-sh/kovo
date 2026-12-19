/**
 * Warm-farm idle reclaim (`docker stop` default) / parallel wake lifecycle (scripts/lib/warm-farm-pause.mts + warm-farm-placement wiring):
 * default-on pause with opt-out, live benchmark lease + idle-window refusals, `warm-*`-only pause/unpause,
 * parallel unpause under 1s,
 * holdFarmNodeSlot unpause-before-resolve / idle stamp + last-lease pause on release / fail-closed unpause,
 * the drainer's throttled standing sweep, the raced-pause rewake, and the real CLI.
 * Hermetic: temp ledgers + a `docker` PATH shim (no Docker, no ssh, no network).
 */
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { homedir, tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { after, describe, test, type TestContext } from 'node:test'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { seedPassingRuntimeSmoke } from './helpers/runtime-smoke-seed.ts'

type Mod = Record<string, any>
const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const STATE_ROOT = mkdtempSync(join(tmpdir(), 'wf-pause-state-'))
process.env.KOVO_STATE_DIR = STATE_ROOT
after(() => rmSync(STATE_ROOT, { recursive: true, force: true }))
// Placement admits untrusted warm-farm work only on verified rootless registry nodes (SANDBOX-RULE).
const FARM_NODES = ['kovo-worker-1', 'kovo-worker-2', 'kovo-worker-3']
writeFileSync(
  join(STATE_ROOT, 'compute-pool.json'),
  JSON.stringify({
    nodes: FARM_NODES.map(name => ({ name, sandboxRuntime: 'podman_rootless_delegated' })),
  }),
)
// ...each with a passing one-container runtime smoke (INFRA-GUARD: a placement gate).
seedPassingRuntimeSmoke(process.env, FARM_NODES)
/** Healthy probed farm nodes (peak-RSS admission needs a probed MemTotal). */
const probe = async () => ({
  nodes: FARM_NODES.map(name => ({
    name,
    host: name,
    online: true,
    load1: 0,
    nproc: 32,
    memTotalKb: 256 * 1024 * 1024,
    memAvailKb: 240 * 1024 * 1024,
    hasClaude: true,
    hasDocker: true,
    diskAvailGb: 500,
    activeContainers: 0,
  })),
})
const load = async (rel: string): Promise<Mod> => import(pathToFileURL(join(REPO_ROOT, rel)).href)
const pause = await load('scripts/lib/warm-farm-pause.mts')
const place = await load('scripts/lib/warm-farm-placement.mjs')
const topo = await load('scripts/lib/warm-farm-topology.mjs')
const CLI = join(REPO_ROOT, 'scripts/lib/warm-farm-pause.mts')
const MIN = 60_000
const NOW = 1_800_000_000_000

function tempDir(t: TestContext): string {
  const root = process.env.KOVO_TMPDIR || join(homedir(), '.cache', 'kovo', 'tmp')
  mkdirSync(root, { recursive: true })
  const d = mkdtempSync(join(root, 'wf-pause-'))
  t.after(() => rmSync(d, { recursive: true, force: true }))
  return d
}

/** Fake `docker`: `ps` prints `ps.txt` (filters ignored), `pause`/`unpause`/`stop`/`start` sleep 0.3s and log `<verb> <name>`. */
function dockerShim(dir: string, names: readonly string[]): { bin: string; log: string } {
  const bin = join(dir, 'bin')
  mkdirSync(bin, { recursive: true })
  const log = join(dir, 'docker.log')
  setPs(dir, names)
  writeFileSync(
    join(bin, 'docker'),
    [
      '#!/bin/sh',
      `case "$1" in`,
      `  ps) cat '${join(dir, 'ps.txt')}' ;;`,
      `  pause|unpause|stop|start) sleep 0.3; echo "$1 $2" >> '${log}' ;;`,
      '  *) exit 9 ;;',
      'esac',
    ].join('\n'),
  )
  chmodSync(join(bin, 'docker'), 0o755)
  return { bin, log }
}
/** `docker ps --format '{{.Names}} {{.State}}'` rows: a bare name gets `state`. */
function setPs(dir: string, names: readonly string[], state = 'running'): void {
  const rows = names.map(n => (n.includes(' ') ? n : `${n} ${state}`))
  writeFileSync(join(dir, 'ps.txt'), `${rows.join('\n')}\n`)
}
const logLines = (log: string) =>
  existsSync(log) ? readFileSync(log, 'utf8').trim().split('\n').sort() : []
const shExec = (bin: string) => async (script: string) => {
  const r = spawnSync('/bin/sh', ['-c', script], {
    encoding: 'utf8',
    env: { ...process.env, PATH: `${bin}:${process.env.PATH}` },
  })
  return { code: r.status, stdout: r.stdout }
}
const snap =
  (leases: { node: string; jobKind: string }[], lastPlacedAt: Record<string, number> = {}) =>
  () => ({
    leases,
    lastPlacedAt,
  })
const MIXED = ['warm-chatapp', 'postgres-main', 'warm-xwapp', 'kovo-lab-db']

describe('pauseIdleWarmFarm', () => {
  test('defaults on and refuses while any benchmark lease is live or before idleMinutes', async t => {
    const dir = tempDir(t)
    const idlePath = join(dir, 'idle.json')
    const exec = async () => assert.fail('docker must not run on a refused pause')
    const base = { env: {}, exec, idlePath, now: NOW, log: () => {} }
    for (const jobKind of pause.BENCH_LEASE_KINDS) {
      const res = await pause.pauseIdleWarmFarm('box-a', {
        ...base,
        snapshot: snap([{ node: 'box-a', jobKind }], { 'box-a': NOW - 60 * MIN }),
      })
      assert.deepEqual(res, { refused: 'bench_lease_live', detail: jobKind })
    }
    // The live lease restarted the idle clock: 14m later is still too short, even with stale lastPlacedAt.
    const short = await pause.pauseIdleWarmFarm('box-a', {
      ...base,
      now: NOW + 14 * MIN,
      snapshot: snap([{ node: 'box-b', jobKind: 'warm-farm' }], { 'box-a': NOW - 60 * MIN }),
    })
    assert.equal(short.refused, 'idle_too_short')
    // No history at all: stamped now, refused (never pause on an unknown history).
    const fresh = await pause.pauseIdleWarmFarm('box-c', { ...base, snapshot: snap([]) })
    assert.deepEqual(fresh, { refused: 'idle_unobserved' })
    const later = await pause.pauseIdleWarmFarm('box-c', {
      ...base,
      now: NOW + 5 * MIN,
      snapshot: snap([]),
    })
    assert.equal(later.refused, 'idle_too_short')
  })

  test('stops (default idle mode) only warm-* containers once idle >= idleMinutes', async t => {
    const dir = tempDir(t)
    const { bin, log } = dockerShim(dir, MIXED)
    const idlePath = join(dir, 'idle.json')
    pause.markWarmFarmBusy('box-a', { idlePath, now: NOW })
    const lines: string[] = []
    const res = await pause.pauseIdleWarmFarm('box-a', {
      env: {},
      exec: shExec(bin),
      idlePath,
      now: NOW + 15 * MIN,
      snapshot: snap([{ node: 'box-b', jobKind: 'bench-scan' }]),
      log: (l: string) => lines.push(l),
    })
    assert.deepEqual(res, {
      mode: 'stop',
      reclaimed: 2,
      containers: ['warm-chatapp', 'warm-xwapp'],
    })
    assert.deepEqual(logLines(log), ['stop warm-chatapp', 'stop warm-xwapp'])
    assert.match(lines[0]!, /^WARM_FARM_RECLAIMED node=box-a mode=stop count=2 idle_ms=900000$/)
  })
})

describe('unpauseWarmFarm', () => {
  test('unpauses paused warm-* containers in parallel (<1s) and never touches other containers', async t => {
    const dir = tempDir(t)
    const names = [
      'warm-a',
      'warm-b',
      'warm-c',
      'warm-d',
      'postgres-main',
      'warm-$(touch pwned)',
      'xwarm-e',
    ]
    const { bin, log } = dockerShim(dir, names)
    setPs(dir, names, 'paused')
    const lines: string[] = []
    const res = await pause.unpauseWarmFarm(
      'box-a',
      { kind: 'node' },
      {
        exec: shExec(bin),
        log: (l: string) => lines.push(l),
      },
    )
    assert.equal(res.ok, true)
    assert.equal(res.count, 4)
    assert.ok(res.elapsedMs < 1000, `4 x 0.3s unpauses ran serially: ${res.elapsedMs}ms`)
    assert.deepEqual(logLines(log), [
      'unpause warm-a',
      'unpause warm-b',
      'unpause warm-c',
      'unpause warm-d',
    ])
    assert.match(
      lines[0]!,
      /^WARM_FARM_WOKEN node=box-a scope=node count=4 started=0 unpaused=4 elapsed_ms=\d+$/,
    )
    assert.equal(existsSync(join(REPO_ROOT, 'pwned')), false)
  })

  test('a failed listing fails closed with a coded line', async () => {
    const lines: string[] = []
    const res = await pause.unpauseWarmFarm(
      'box-a',
      { kind: 'node' },
      {
        exec: async () => ({ code: 255, stdout: '', error: 'exit_255' }),
        log: (l: string) => lines.push(l),
      },
    )
    assert.equal(res.ok, false)
    assert.match(
      lines[0]!,
      /^WARM_FARM_UNPAUSE_FAILED node=box-a scope=node error=docker ps failed: exit_255$/,
    )
  })
})

describe('holdFarmNodeSlot warm-farm power wiring', () => {
  test('unpauses before resolving, stamps idle on release, and fails closed on a failed unpause', async t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const topology = topo.DEFAULT_TOPOLOGY
    const calls: string[] = []
    const power = {
      unpause: async () => (calls.push('unpause'), { ok: true }),
      markIdle: () => calls.push('idle'),
      pauseIdle: async () => (calls.push('pause'), { paused: 0, containers: [] }),
    }
    const hold = await place.holdFarmNodeSlot({
      topology,
      node: 'kovo-worker-2',
      leaseOpts,
      power,
      probe,
    })
    assert.equal(hold.held, true)
    assert.deepEqual(calls, ['unpause'])
    assert.deepEqual(await hold.release(), { paused: 0, containers: [] })
    assert.equal(hold.release(), null)
    assert.deepEqual(calls, ['unpause', 'idle', 'pause'])
    calls.length = 0
    const failing = {
      unpause: async () => ({ ok: false }),
      markIdle: () => calls.push('idle'),
      pauseIdle: async () => assert.fail('a failed unpause never pauses'),
    }
    const refused = await place.holdFarmNodeSlot({
      topology,
      node: 'kovo-worker-2',
      leaseOpts,
      power: failing,
      probe,
    })
    assert.deepEqual([refused.held, refused.reason], [false, 'warm_farm_unpause_failed'])
    const ledger = JSON.parse(readFileSync(leaseOpts.path, 'utf8'))
    assert.deepEqual(ledger.leases, [], 'a failed unpause releases the lease')
    assert.deepEqual(calls, ['idle'])
  })

  test('release pauses only once the last scan lease on the node drops; pause errors stay fail-open', async t => {
    const leaseOpts = { path: join(tempDir(t), 'pool-leases.json') }
    const topology = topo.DEFAULT_TOPOLOGY
    const pauses: string[] = []
    const power = {
      unpause: async () => ({ ok: true }),
      markIdle: () => {},
      pauseIdle: async () => (pauses.push('pause'), { paused: 1, containers: ['warm-a'] }),
    }
    const spec = { topology, node: 'kovo-worker-1', leaseOpts, power, probe }
    const first = await place.holdFarmNodeSlot(spec)
    const second = await place.holdFarmNodeSlot({ ...spec, jobKind: 'flash-scan' })
    assert.deepEqual([first.held, second.held], [true, true])
    assert.deepEqual(await first.release(), { refused: 'bench_lease_live' })
    assert.deepEqual(pauses, [], 'another scan lease is still live on the node')
    assert.deepEqual(await second.release(), { paused: 1, containers: ['warm-a'] })
    assert.deepEqual(pauses, ['pause'])

    const throwing = { ...power, pauseIdle: async () => Promise.reject(new Error('ssh down')) }
    const third = await place.holdFarmNodeSlot({ ...spec, power: throwing })
    assert.deepEqual(await third.release(), { refused: 'pause_failed', detail: 'ssh down' })
    const ran = await place.withFarmNodeLease(spec, async () => 'scan-done')
    assert.deepEqual([ran.placed, ran.value], [true, 'scan-done'])
    assert.deepEqual(pauses, ['pause', 'pause'], 'withFarmNodeLease awaits the release pause')
  })
})

describe('createWarmFarmIdleSweep (coord-backlog-drainer standing sweep)', () => {
  test('throttles to one background pass per interval, never overlaps, and honours the opt-out', async () => {
    let now = NOW
    const calls: string[] = []
    const lines: string[] = []
    const opts = {
      env: {},
      intervalMs: 15 * MIN,
      clock: () => now,
      nodes: () => [
        { name: 'kovo-worker-1', local: false },
        { name: 'kovo-worker-3', local: true },
      ],
      pauseIdle: async (node: string, o: { local: boolean }) => {
        calls.push(`${node}:${o.local}`)
        if (node === 'kovo-worker-3') throw new Error('docker ps failed: exit_255')
        return { paused: 2, containers: ['warm-a', 'warm-b'] }
      },
      log: (l: string) => lines.push(l),
    }
    const sweep = place.createWarmFarmIdleSweep(opts)
    assert.equal(sweep.maybeSweep(), null, 'the first pass waits a full interval')
    now += 15 * MIN
    const pass = sweep.maybeSweep()
    assert.ok(pass)
    assert.equal(sweep.maybeSweep(), null, 'never overlaps an in-flight pass')
    assert.deepEqual(await pass, [
      { node: 'kovo-worker-1', paused: 2, containers: ['warm-a', 'warm-b'] },
      { node: 'kovo-worker-3', error: 'Error: docker ps failed: exit_255' },
    ])
    assert.deepEqual(calls, ['kovo-worker-1:false', 'kovo-worker-3:true'])
    assert.match(lines[0]!, /^WARM_FARM_SWEEP_FAILED node=kovo-worker-3 error=docker ps failed/)
    now += 14 * MIN
    assert.equal(sweep.maybeSweep(), null, 'throttled until 15m after the last pass')
    now += MIN
    assert.ok(await sweep.maybeSweep())
    assert.equal(calls.length, 4)
    assert.deepEqual(await sweep.settled(), [])

    const off = place.createWarmFarmIdleSweep({ ...opts, env: { KOVO_WARM_FARM_AUTO_PAUSE: '0' } })
    now += 60 * MIN
    assert.equal(off.maybeSweep(), null)
    assert.equal(calls.length, 4, 'KOVO_WARM_FARM_AUTO_PAUSE=0 never sweeps')
  })

  test('a lease placed during the reclaim gets its containers started again', async t => {
    const dir = tempDir(t)
    const { bin, log } = dockerShim(dir, ['warm-a'])
    const idlePath = join(dir, 'idle.json')
    pause.markWarmFarmBusy('box-a', { idlePath, now: NOW })
    let reads = 0
    const res = await pause.pauseIdleWarmFarm('box-a', {
      env: {},
      exec: shExec(bin),
      idlePath,
      now: NOW + 15 * MIN,
      snapshot: () => ({
        leases: reads++ === 0 ? [] : [{ node: 'box-a', jobKind: 'warm-farm' }],
        lastPlacedAt: {},
      }),
      log: () => {},
    })
    assert.deepEqual(res, { refused: 'bench_lease_raced', detail: 'warm-farm' })
    assert.deepEqual(readFileSync(log, 'utf8').trim().split('\n'), ['stop warm-a', 'start warm-a'])
  })
})

describe('warm-farm-pause CLI (real process)', () => {
  const run = (args: string[], env: NodeJS.ProcessEnv) =>
    spawnSync(process.execPath, [CLI, ...args], {
      encoding: 'utf8',
      env: { ...process.env, ...env },
      timeout: 10_000,
    })

  test('unpause --local, live-lease refusal, explicit opt-out, default idle stop, and usage error', async t => {
    const dir = tempDir(t)
    const { bin, log } = dockerShim(dir, MIXED)
    setPs(dir, MIXED, 'exited')
    const PATH = `${bin}:${process.env.PATH}`
    const state = join(dir, 'state')
    mkdirSync(state)
    const up = run(['unpause', '--node', 'box-a', '--local'], { PATH, KOVO_STATE_DIR: state })
    assert.equal(up.status, 0, up.stderr)
    assert.equal(JSON.parse(up.stdout).count, 2)
    assert.match(
      up.stderr,
      /WARM_FARM_WOKEN node=box-a scope=node count=2 started=2 unpaused=0 elapsed_ms=\d+/,
    )
    setPs(dir, MIXED, 'running')

    const leasePath = join(dir, 'pool-leases.json')
    const hold = await place.holdFarmNodeSlot({
      topology: topo.DEFAULT_TOPOLOGY,
      node: 'kovo-worker-2',
      leaseOpts: { path: leasePath },
      jobKind: 'flash-scan',
      power: null,
      probe,
    })
    const env = {
      PATH,
      KOVO_STATE_DIR: state,
      KOVO_POOL_LEASES_PATH: leasePath,
      KOVO_WARM_FARM_AUTO_PAUSE: undefined,
    }
    const busy = run(['pause-idle', '--node', 'kovo-worker-2', '--local'], env)
    assert.equal(busy.status, 0, busy.stderr)
    assert.deepEqual(JSON.parse(busy.stdout), { refused: 'bench_lease_live', detail: 'flash-scan' })
    hold.release()

    writeFileSync(
      join(state, 'warm-farm-idle.json'),
      JSON.stringify({ lastBusyAt: { 'kovo-worker-2': 1 } }),
    )
    // A fresh ledger: the released lease's recent lastPlacedAt would (correctly) still hold the node hot.
    const idleEnv = { ...env, KOVO_POOL_LEASES_PATH: join(dir, 'idle-leases.json') }
    const pauseArgs = ['pause-idle', '--node', 'kovo-worker-2', '--local', '--idle-minutes', '15']
    const optOut = run(pauseArgs, { ...idleEnv, KOVO_WARM_FARM_AUTO_PAUSE: '0' })
    assert.equal(optOut.status, 0, optOut.stderr)
    assert.deepEqual(JSON.parse(optOut.stdout), { refused: 'auto_pause_disabled' })
    assert.ok(logLines(log).every(line => line.startsWith('start ')))

    const idle = run(pauseArgs, idleEnv)
    assert.equal(idle.status, 0, idle.stderr)
    assert.deepEqual(JSON.parse(idle.stdout), {
      mode: 'stop',
      reclaimed: 2,
      containers: ['warm-chatapp', 'warm-xwapp'],
    })
    assert.deepEqual(
      logLines(log).filter(l => l.startsWith('stop ')),
      ['stop warm-chatapp', 'stop warm-xwapp'],
    )
    assert.equal(run(['pause-idle'], env).status, 2)
  })
})
