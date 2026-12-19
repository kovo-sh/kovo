/**
 * Merge gates vs the coordinator host: gate-priority placement scores `local` minus its coordinator reserve (non-pool
 * cores: probed load1 less leased in-flight cores, scripts/lib/pool-coordinator-reserve.mts); `local` is a gate's node
 * only when no remote is admitted (`reason=no_remote_eligible`) or it truly has more free cores than every remote.
 * Every merge-batch local fallback holds a logged forced `local` lease (scripts/lib/merge-gate-local-lease.mts), and
 * a `place` without a known jobKind is a hard error (scripts/lib/pool-leases.mjs).
 * A scheduler-held local gate lease is renewed while the gate runs, a throwing forced-lease release never replaces the
 * gate verdict, and the CLI default R3-05 kernel review fails closed when its checker is missing (scripts/merge-batch.mjs).
 * Injected probes and in-memory ledgers; one real `pool-scheduler.mjs pick` process pair behind an ssh shim.
 */
import { DEFAULT_SHARD_REQUEST } from '../scripts/lib/merge-batch-shard-request.mts'
import { after, describe, it } from 'node:test'
import assert from 'node:assert/strict'
import { spawnSync } from 'node:child_process'
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
// Untyped .mjs modules: imported by URL so the test reads them as `any` (no declaration files).
const load = (rel: string) => import(pathToFileURL(join(REPO_ROOT, 'scripts', rel)).href)
const pool = await load('pool-scheduler.mjs')
const leases = await load('lib/pool-leases.mjs')
const { coordinatorReserveCores, formatPlaceScores } = await load(
  'lib/pool-coordinator-reserve.mts',
)
const { selectNodeForProfile } = await load('lib/pool-headroom.mjs')
const { leaseLocalGate } = await load('lib/merge-gate-local-lease.mts')
const mb = await load('merge-batch.mjs')
const SCHEDULER = join(REPO_ROOT, 'scripts', 'pool-scheduler.mjs')
const GB = 1024 * 1024
const roots: string[] = []
after(() => {
  for (const d of roots) rmSync(d, { recursive: true, force: true })
})

type Node = Record<string, unknown> & { name: string }
function node(name: string, o: Record<string, unknown> = {}): Node {
  const local = name === 'local'
  return {
    name,
    local,
    interactive: local,
    ...(local ? {} : { host: name }),
    online: true,
    load1: 0,
    load5: 0,
    nproc: 32,
    memTotalKb: 92 * GB,
    memAvailKb: 80 * GB,
    hasClaude: true,
    hasDocker: true,
    hasKvm: false,
    heavyProcs: null,
    ...o,
  }
}
const perCore = (n: number, r: number) => ({ nproc: n, load1: n * r, load5: n * r })

describe('merge-gate coordinator reserve scoring', () => {
  it('remotes and local at 0.6/core with a 10-core coordinator reserve -> a remote', () => {
    const nodes = [
      node('local', perCore(32, 0.6)),
      node('kovo-worker-1', perCore(32, 0.6)),
      node('kovo-worker-2', perCore(32, 0.6)),
    ]
    const inflight = { local: { cores: 9.2, ramGb: 0, jobs: 1 } }
    assert.equal(coordinatorReserveCores(nodes[0], inflight.local), 10)
    const d = pool.selectNode(nodes, 'merge-gate', inflight)
    assert.equal(d.action, 'place')
    assert.notEqual(d.node, 'local')
    const scores = Object.fromEntries(
      d.scores.map((s: { node: string; reserve: number }) => [s.node, s.reserve]),
    )
    assert.equal(scores['kovo-worker-1'], 0)
    assert.equal(scores['kovo-worker-2'], 0)
    const lines = formatPlaceScores(d, 'merge-gate')
    assert.match(
      lines[0],
      new RegExp(`^PLACE_SCORE job=merge-gate node=${d.node} free=[\\d.-]+ reserve=0 chosen$`),
    )
  })

  it('a local pick that only wins on raw headroom moves to an admitted remote once the reserve is scored', () => {
    // Remote under the headless-first floor (ratio < 0.15) but admitted (>= 0.08, 4 free cores): base picks local.
    const nodes = [node('local', { nproc: 40, load1: 14 }), node('kovo-worker-1', { load1: 23.2 })]
    const raw = selectNodeForProfile(
      nodes,
      pool.resolveProfile('merge-gate'),
      {},
      { minHeadroom: 0.08 },
    )
    assert.equal(raw.node, 'local', 'precondition: raw headroom prefers local')
    const d = pool.selectNode(nodes, 'merge-gate')
    assert.equal(d.node, 'kovo-worker-1')
    const local = d.scores.find((s: { node: string }) => s.node === 'local')
    assert.deepEqual([local.reserve, local.free], [14, -4])
    // Truly idle coordinator: more scored free cores than every remote, so it keeps the gate.
    const idle = pool.selectNode([node('local', { nproc: 40, load1: 1 }), nodes[1]], 'merge-gate')
    assert.equal(idle.node, 'local')
    assert.equal(idle.reason, undefined)
  })

  it('all remotes saturated -> local with reason=no_remote_eligible; non-gate kinds are not rescored', () => {
    const nodes = [
      node('local'),
      node('kovo-worker-1', perCore(32, 1)),
      node('kovo-worker-2', perCore(32, 1.2)),
    ]
    const d = pool.selectNode(nodes, 'merge-gate')
    assert.deepEqual([d.action, d.node, d.reason], ['place', 'local', 'no_remote_eligible'])
    assert.ok(
      formatPlaceScores(d, 'merge-gate')[0].startsWith('PLACE_SCORE job=merge-gate node=local '),
    )
    assert.equal(pool.selectNode(nodes, 'coding-worker').scores, undefined)
  })

  it('two speculative gates of one consumer place on two different nodes (shared lease ledger)', () => {
    const store = leases.createMemoryLeaseStore()
    const nodes = [node('local', perCore(32, 0.6)), node('kovo-worker-1'), node('kovo-worker-2')]
    const now = Date.now()
    const a = pool.pickWithLeases(nodes, { job: 'merge-gate' }, { store, now })
    const b = pool.pickWithLeases(nodes, { job: 'merge-gate' }, { store, now: now + 1 })
    assert.ok(a.lease && b.lease)
    assert.notEqual(a.decision.node, b.decision.node)
    assert.ok(!a.decision.local && !b.decision.local)
  })
})

describe('place events require a known jobKind', () => {
  const place = () => ({ action: 'place', node: 'kovo-worker-1' })
  const spec = (o: Record<string, unknown> = {}) => ({
    pid: process.pid,
    ttlMs: 60_000,
    cores: 1,
    ramGb: 1,
    ...o,
  })

  it('a place without jobKind (leased or not) or with an unknown kind fails', () => {
    const store = leases.createMemoryLeaseStore()
    assert.throws(
      () => leases.transactPlacement({ store, select: place, lease: null }),
      /known jobKind/,
    )
    assert.throws(
      () => leases.transactPlacement({ store, select: place, lease: () => spec() }),
      /known jobKind/,
    )
    assert.throws(
      () => leases.transactPlacement({ store, select: place, lease: null, jobKind: 'nope' }),
      /known jobKind/,
    )
    assert.equal(store.ledger.leases.length, 0, 'a rejected kind records no lease')
    const ok = leases.transactPlacement({
      store,
      select: place,
      lease: () => spec(),
      jobKind: 'merge-gate',
    })
    assert.equal(ok.lease.jobKind, 'merge-gate')
  })

  it('the forced local gate lease logs reason=no_remote_eligible and is released once', async () => {
    const lines: string[] = []
    const release = await leaseLocalGate({
      reason: 'no_remote_eligible',
      label: 'agents/x',
      log: (m: string) => lines.push(m),
    })
    assert.match(
      lines[0],
      /^merge-batch: PLACE node=local job=merge-gate reason=no_remote_eligible lease=pl-\S+ \(agents\/x\)$/,
    )
    release()
    release()
    await assert.rejects(leaseLocalGate({ reason: 'No Remote', label: 'x' }), /invalid reason/)
  })

  it('a forced local lease whose ledger release throws logs it and never throws into the gate finally', async t => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-gate-release-')))
    roots.push(dir)
    const prev = process.env.KOVO_POOL_LEASES_PATH
    t.after(() => {
      if (prev === undefined) delete process.env.KOVO_POOL_LEASES_PATH
      else process.env.KOVO_POOL_LEASES_PATH = prev
    })
    process.env.KOVO_POOL_LEASES_PATH = join(dir, 'pool-leases.json')
    const lines: string[] = []
    const release = await leaseLocalGate({
      reason: 'no_remote_eligible',
      label: 'x',
      log: (m: string) => lines.push(m),
    })
    assert.match(lines[0], /lease=pl-\S+/)
    writeFileSync(join(dir, 'blocker'), '')
    process.env.KOVO_POOL_LEASES_PATH = join(dir, 'blocker', 'pool-leases.json') // ENOTDIR on the ledger lock
    assert.doesNotThrow(() => release())
    assert.match(
      lines.at(-1) ?? '',
      /^merge-batch: lease release failed lease=pl-\S+ \(.+\); it expires with its TTL$/,
    )
  })
})

describe('merge-batch local gate leases and kernel review', () => {
  it('a scheduler-held local gate lease is renewed while the gate runs, then released', async t => {
    const repo = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-gate-held-')))
    const stateDir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-gate-held-state-')))
    roots.push(repo, stateDir)
    const gitEnv = { ...process.env, GIT_CONFIG_GLOBAL: '/dev/null', GIT_CONFIG_NOSYSTEM: '1' }
    const git = (...a: string[]) =>
      spawnSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...a], {
        cwd: repo,
        encoding: 'utf8',
        env: gitEnv,
      })
    git('init', '-q', '-b', 'main')
    writeFileSync(join(repo, 'a.txt'), 'a\n')
    git('add', '-A')
    git('commit', '-qm', 'base')
    const sha = git('rev-parse', 'HEAD').stdout.trim()
    const keys = [
      'KOVO_MERGE_BATCH_GATE_CMD',
      'KOVO_GATE_CACHE_BYPASS',
      'KOVO_MERGE_GATE_LEASE_RENEW_SEC',
    ] as const
    const prev = keys.map(k => process.env[k])
    t.after(() =>
      keys.forEach((k, i) =>
        prev[i] === undefined ? delete process.env[k] : (process.env[k] = prev[i]),
      ),
    )
    delete process.env.KOVO_MERGE_BATCH_GATE_CMD
    process.env.KOVO_GATE_CACHE_BYPASS = '1'
    process.env.KOVO_MERGE_GATE_LEASE_RENEW_SEC = '1'
    const released: string[] = []
    const renewed: string[] = []
    // Mocked interval clock: the gate run advances it past one 1s renew period (no real-clock sleeps).
    t.mock.timers.enable({ apis: ['setInterval'] })
    const pick = {
      action: 'place',
      local: true,
      node: 'local',
      leaseId: 'L9',
      reason: 'no_remote_eligible',
    }
    const gate = mb.makeDefaultGate(
      { repo, base: 'main', remoteGate: 'auto', stateDir },
      {
        spawnSync: (_bin: string, argv: string[]) => {
          if (argv[1] === 'release')
            released.push(argv[argv.indexOf('--lease-id') + 1] ?? argv.join(' '))
          return { status: 0, stdout: argv[1] === 'pick' ? `${JSON.stringify(pick)}\n` : '' }
        },
        runLogged: async () => (t.mock.timers.tick(1200), 0),
        renewLease: (id: string) => (renewed.push(id), { id }),
      },
    )
    const r = await gate({
      baseSha: sha,
      tipSha: sha,
      label: 'held',
      priorityLane: 'landing',
      shardRequest: DEFAULT_SHARD_REQUEST,
      hint: 'local',
    })
    assert.deepEqual([r.ok, r.host], [true, 'local'])
    assert.ok(
      renewed.length >= 1 && renewed.every(id => id === 'L9'),
      `renewals: ${renewed.join(',')}`,
    )
    assert.equal(released.length, 1, 'the held lease is released once, after the gate')
    const after = renewed.length
    t.mock.timers.tick(5000)
    assert.equal(renewed.length, after, 'the heartbeat stops with the gate')
  })

  it('the CLI default kernel review fails closed when check-kernel-review.ts is missing', () => {
    const missing = join(tmpdir(), 'kovo-no-such-dir', 'check-kernel-review.ts')
    const r = mb.defaultKernelReview({ worktree: REPO_ROOT, base: 'HEAD' }, missing)
    assert.equal(r.ok, false)
    assert.match(r.note, /kernel review script missing/)
  })
})

describe('pool-scheduler pick (real process): merge gates spread and journal their jobKind', () => {
  it('two merge-gate picks land on two remotes, log PLACE_SCORE, and every place event carries jobKind', () => {
    const dir = realpathSync(mkdtempSync(join(tmpdir(), 'kovo-gate-reserve-')))
    roots.push(dir)
    const bin = join(dir, 'bin')
    mkdirSync(bin)
    // Probe line: l1 l5 nproc memTotal memAvail claude docker kvm heavy dk dc dr ds pc pm codex bench (32-core idle).
    const line = `1 1 32 ${64 * GB} ${60 * GB} 1 1 0 0 ${500 * GB} 0 0 0 -1 -1 0 0`
    writeFileSync(
      join(bin, 'ssh'),
      `#!/bin/sh\ncase "$6" in\n  box-a|box-b) echo "${line}" ;;\n  *) exit 255 ;;\nesac\n`,
    )
    chmodSync(join(bin, 'ssh'), 0o755)
    const events = join(dir, 'pool-events.jsonl')
    const env: Record<string, string> = {}
    for (const [k, v] of Object.entries(process.env))
      if (v !== undefined && !k.startsWith('NODE_TEST')) env[k] = v
    Object.assign(env, {
      KOVO_SSH_BIN: join(bin, 'ssh'),
      KOVO_STATE_DIR: dir,
      KOVO_POOL_LEASES_PATH: join(dir, 'pool-leases.json'),
      KOVO_POOL_EVENTS_PATH: events,
      KOVO_POOL_LEASES_OFF: '',
      KOVO_COMPUTE_POOL: JSON.stringify([
        { name: 'box-a', host: 'box-a' },
        { name: 'box-b', host: 'box-b' },
      ]),
    })
    const pick = () =>
      spawnSync(process.execPath, [SCHEDULER, 'pick', '--job', 'merge-gate', '--json'], {
        cwd: REPO_ROOT,
        env,
        encoding: 'utf8',
        timeout: 10_000,
      })
    const runs = [pick(), pick()]
    for (const r of runs) assert.equal(r.status, 0, r.stderr)
    const placed = runs.map(r => JSON.parse(r.stdout.trim()))
    assert.deepEqual(placed.map(d => d.node).sort(), ['box-a', 'box-b'])
    for (const r of runs)
      assert.match(
        r.stderr,
        /\[pool-scheduler\] PLACE_SCORE job=merge-gate node=box-[ab] free=[\d.]+ reserve=0 chosen/,
      )
    const ev = readFileSync(events, 'utf8')
      .trim()
      .split('\n')
      .map(l => JSON.parse(l))
      .filter(e => e.type === 'place')
    assert.equal(ev.length, 2)
    for (const e of ev) assert.deepEqual([e.jobKind, e.leased], ['merge-gate', true])
  })
})
